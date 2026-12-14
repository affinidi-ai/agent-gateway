Feature: MCP answers in the MCP server's own format
  An MCP client accepts JSON and an event stream on every POST, and the MCP
  server picks one. The gateway passes a JSON answer on as JSON, and sends it as
  one event only to a caller that accepts nothing but an event stream. It reads
  the answer, so it asks the MCP server for one that isn't compressed.

  Scenario Outline: A tool call answered with JSON comes back in a format the caller accepts
    Given MCP surface "alpha" targets MCP server "bravo"
    And MCP server "bravo" supports tool invocation
    When the caller invokes MCP tool "echo" accepting "<accept>"
    Then the response status is 200
    And the response content type is "<content_type>"
    And the MCP response result matches MCP server "bravo" response result

    Examples:
      | accept                                  | content_type      |
      | application/json, text/event-stream     | application/json  |
      | text/event-stream, application/json     | application/json  |
      | application/json                        | application/json  |
      | text/event-stream                       | text/event-stream |
      | text/event-stream, application/json;q=0 | text/event-stream |

  Scenario: A tool catalog the MCP server sent as an event stream stays an event stream
    Given MCP surface "alpha" targets MCP server "bravo"
    And MCP server "bravo" publishes its tool catalog as an event stream
    When the caller sends an MCP tools/list request accepting "application/json, text/event-stream"
    Then the response status is 200
    And the response content type is "text/event-stream"
    And the MCP response tool catalog includes a tool named "get_news"

  Scenario: An initialize answered with JSON stays JSON and carries a session id
    Given MCP surface "alpha" targets MCP server "bravo"
    And MCP server "bravo" supports initialization
    When the caller sends an MCP initialize request accepting "application/json, text/event-stream"
    Then the response status is 200
    And the response content type is "application/json"
    And the response carries a non-empty "mcp-session-id" header

  Scenario Outline: A caller that accepts gzip gets an MCP server's answer uncompressed
    Given MCP surface "alpha" targets MCP server "bravo"
    And MCP server "bravo" compresses its tool results when asked
    When the caller invokes MCP tool "echo" accepting "<accept>" and gzip-compressed answers
    Then the response status is 200
    And the response content type is "<content_type>"
    And the response does not include header "content-encoding"
    And the MCP response result matches MCP server "bravo" response result
    And MCP server "bravo" received header "accept-encoding" with value "identity"

    Examples:
      | accept                              | content_type      |
      | application/json, text/event-stream | application/json  |
      | text/event-stream                   | text/event-stream |

  Scenario: An MCP server that compresses although not asked is refused
    Given MCP surface "alpha" targets MCP server "bravo"
    And MCP server "bravo" compresses its tool results even when not asked
    When the caller invokes MCP tool "echo" accepting "text/event-stream" and gzip-compressed answers
    Then the response status is 502
    And the response says the Target's answer is compressed
    And the response does not include header "content-encoding"
    And MCP server "bravo" received header "accept-encoding" with value "identity"

  Scenario: An MCP server that streams a compressed answer although not asked is refused
    Given MCP surface "alpha" targets MCP server "bravo"
    And MCP server "bravo" streams its tool results as gzip-compressed events even when not asked
    When the caller invokes MCP tool "echo" accepting "application/json, text/event-stream" and gzip-compressed answers
    Then the response status is 502
    And the response says the Target's answer is compressed
    And MCP server "bravo" received header "accept-encoding" with value "identity"

  Scenario: A Legacy SSE-only MCP server whose session stream is compressed although not asked is refused
    Given MCP surface "alpha" targets MCP server "bravo"
    And MCP server "bravo" serves only Legacy SSE and compresses its session stream even when not asked
    When the caller invokes MCP tool "echo" accepting "application/json, text/event-stream" and gzip-compressed answers
    Then the response status is 502
    And the response says the Target's answer is compressed
    And MCP server "bravo" was asked for its Legacy SSE session stream with header "accept-encoding" "identity"

  Scenario: A tool the surface gates out stays hidden when the MCP server compresses its tool catalog
    Given MCP surface "alpha" targets MCP server "bravo"
    And MCP server "bravo" compresses its tool catalog when asked
    And the MCP surface gates out tool "summarize"
    When the caller sends an MCP tools/list request accepting gzip-compressed answers
    Then the response status is 200
    And the MCP response tool catalog does not include a tool named "summarize"
    And the MCP response tool catalog includes a tool named "get_news"
