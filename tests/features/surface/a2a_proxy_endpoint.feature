Feature: A2A proxy endpoint targets a non-A2A managed agent
  An A2A surface can target an A2A proxy endpoint backed by a managed agent
  that does not speak A2A directly. The surface remains the public A2A endpoint
  while the proxy adapts text-only A2A message/send requests to the configured
  Target service and returns A2A responses.

  An A2A-proxy surface accepts the A2A versions its settings name, and its card
  lists them. One stored without settings, as before per-surface A2A settings,
  accepts 0.3 and 1.0; one created now accepts 1.0 only unless asked otherwise.
  A caller using message/send reads the A2A 0.3 reply and one using SendMessage
  reads the 1.0 reply. It checks only the JSON-RPC envelope, not the A2A message
  shape. Unless a scenario says otherwise, its requests send A2A-Version 1.0.

  Background:
    Given non-A2A managed agent "bravo" is available
    And A2A proxy "worker" targets non-A2A managed agent "bravo"
    And A2A surface "alpha" exists for route "/example" targeting A2A proxy "worker"

  Scenario: Text message/send reaches the Target service and returns an A2A text response
    When the caller sends an A2A message/send request to surface "alpha" with text "hello worker"
    Then the response status is 200
    And non-A2A managed agent "bravo" received text "hello worker"
    And the A2A response result contains text from non-A2A managed agent "bravo"
    And the A2A response id matches the request id

  Scenario: A request forwarded through the A2A proxy is recorded as forwarded
    Given the VP Audit Log keeps only audit events "request_forwarded"
    When the caller sends an A2A message/send request to surface "alpha" with text "hello worker"
    Then the response status is 200
    And non-A2A managed agent "bravo" received text "hello worker"
    And the VP Audit Log records the forwarded request once

  Scenario: Multiple text parts are sent to the Target service deterministically
    When the caller sends an A2A message/send request to surface "alpha" with text parts "hello" and "worker"
    Then the response status is 200
    And non-A2A managed agent "bravo" received text "hello\nworker"
    And the A2A response result contains text from non-A2A managed agent "bravo"

  Scenario: Non-text message parts are rejected before the Target service is called
    When the caller sends an A2A message/send request to surface "alpha" with a non-text part
    Then the response status is 200
    And the A2A response is a JSON-RPC invalid params error
    And non-A2A managed agent "bravo" was not called

  Scenario: A surface that accepts A2A 1.0 only refuses a caller that does not negotiate it
    Given the surface accepts A2A versions "1.0"
    When the caller sends an A2A message/send request to surface "alpha" without an A2A-Version header
    Then the response status is 400
    And the response is a JSON-RPC error with code -32009
    And the response error lists only the supported versions "1.0"
    And non-A2A managed agent "bravo" was not called

  Scenario: Unsupported A2A methods are rejected before the Target service is called
    When the caller sends A2A method "tasks/get" to surface "alpha"
    Then the response status is 200
    And the A2A response is a JSON-RPC method not found error
    And non-A2A managed agent "bravo" was not called

  # Note: a served message/send (the A2A 0.3 reply, also without an A2A-Version
  # header) and a served SendMessage (the 1.0 reply) are covered by the A2A proxy
  # component tests. They are not asserted here because the positive Direct Line
  # path needs outbound dialling to a loopback Target, which the egress policy
  # blocks in this harness — the reason the other positive proxy scenarios do not
  # execute either.

  Scenario Outline: An unsupported method stays refused whatever spelling is used
    # Negotiating 1.0 must not unlock an operation the proxy cannot serve.
    When the caller sends A2A method "<method>" to surface "alpha" with header "A2A-Version" set to "<version>"
    Then the response status is 200
    And the A2A response is a JSON-RPC method not found error
    And non-A2A managed agent "bravo" was not called

    Examples:
      | method               | version |
      | GetTask              | 1.0     |
      | tasks/get            | 1.0     |
      | GetExtendedAgentCard | 1.0     |

  Scenario Outline: Methods the proxy cannot serve are refused in either era
    # Streaming and the extended card are advertised as unsupported on the
    # synthesized card, so the runtime must refuse them consistently.
    When the caller sends A2A method "<method>" to surface "alpha"
    Then the response status is 200
    And the A2A response is a JSON-RPC method not found error
    And non-A2A managed agent "bravo" was not called

    Examples:
      | method                             |
      | message/stream                     |
      | SendStreamingMessage               |
      | GetTask                            |
      | ListTasks                          |
      | agent/getAuthenticatedExtendedCard |
      | GetExtendedAgentCard               |

  Scenario: The synthesized agent card of a surface that accepts A2A 1.0 only is a 1.0 document
    # v1.0 collapses the transports into an ordered supportedInterfaces array and
    # renames or removes several v0.x fields. A surface that accepts 1.0 only has
    # one 1.0 interface and none of the v0.3 fields.
    Given the surface accepts A2A versions "1.0"
    When the caller fetches the agent card for surface "alpha"
    Then the response status is 200
    And the agent card at "/supportedInterfaces/0/protocolBinding" is "JSONRPC"
    And the agent card at "/supportedInterfaces/0/protocolVersion" is "1.0"
    And the agent card at "/supportedInterfaces/1" is absent
    And the agent card at "/provider/organization" is "Affinidi"
    And the agent card at "/capabilities/extendedAgentCard" is "false"
    # The v0.3 fields, including the top-level version 1.0 moved onto each interface.
    And the agent card at "/protocolVersion" is absent
    And the agent card at "/url" is absent
    And the agent card at "/preferredTransport" is absent
    And the agent card at "/agentProvider" is absent
    And the agent card at "/supportsAuthenticatedExtendedCard" is absent
    # Removed outright by v1.0 with no successor, so it is not resurrected.
    And the agent card at "/capabilities/stateTransitionHistory" is absent
    And the agent card at "/supportedInterfaces/0/transport" is absent

  Scenario: The synthesized agent card of a surface stored without A2A settings also serves A2A 0.3
    # A surface from before per-surface A2A settings keeps accepting 0.3, so its
    # card lists both versions and keeps the v0.3 fields a 0.3 caller reads.
    When the caller fetches the agent card for surface "alpha"
    Then the response status is 200
    And the agent card at "/supportedInterfaces/0/protocolVersion" is "1.0"
    And the agent card at "/supportedInterfaces/1/protocolVersion" is "0.3"
    And the agent card at "/preferredTransport" is "JSONRPC"
    And the agent card at "/agentProvider/organization" is "Affinidi"
    And the agent card url points to the surface Access Point

  Scenario: Disabled A2A proxy endpoints return a clear Target error
    Given A2A proxy "worker" is disabled
    When the caller sends an A2A message/send request to surface "alpha" with text "hello worker"
    Then the response status is 200
    And the A2A response is a JSON-RPC error for a disabled A2A proxy
    And non-A2A managed agent "bravo" was not called

  Scenario: An A2A proxy stored with a host outside the Direct Line service is refused before its Target service is called
    Given A2A proxy "worker" was stored with a base URL outside the Direct Line service
    And the gateway keeps its log of warnings
    When the caller sends an A2A message/send request to surface "alpha" with text "hello worker"
    Then the response status is 200
    And the A2A response is a JSON-RPC error for an unavailable A2A proxy target that does not say why
    And non-A2A managed agent "bravo" was not called
    And the gateway log has a warning containing "A2A proxy base URL is not an https URL on a Direct Line service host"

  Scenario: Target service timeout returns a Target timeout error
    Given non-A2A managed agent "bravo" does not answer before the proxy timeout
    When the caller sends an A2A message/send request to surface "alpha" with text "hello worker"
    Then the response status is 200
    And the A2A response is a JSON-RPC Target timeout error
    And non-A2A managed agent "bravo" received text "hello worker"

  Scenario: A response policy refuses the A2A proxy's answer before it reaches the caller
    Given surface "alpha" has a response policy that denies every response
    And the VP Audit Log keeps every audit event
    When the caller sends an A2A message/send request to surface "alpha" with text "hello worker"
    Then the response status is 403
    And the response body is error "response_policy_denied"
    And non-A2A managed agent "bravo" received text "hello worker"
    And the VP Audit Log records a response policy "deny"

  Scenario: A response policy lets the A2A proxy's answer reach the caller
    Given surface "alpha" has a response policy that allows every response
    And the VP Audit Log keeps every audit event
    When the caller sends an A2A message/send request to surface "alpha" with text "hello worker"
    Then the response status is 200
    And the A2A response result contains text from non-A2A managed agent "bravo"
    And the VP Audit Log records a response policy "allow"

  Scenario: A response policy does not check the A2A proxy's own error answer
    Given non-A2A managed agent "bravo" does not answer before the proxy timeout
    And surface "alpha" has a response policy that denies every response
    And the VP Audit Log keeps every audit event
    When the caller sends an A2A message/send request to surface "alpha" with text "hello worker"
    Then the response status is 200
    And the A2A response is a JSON-RPC Target timeout error
    And the VP Audit Log records no response policy decision

  Scenario: Agent card is synthesized from the proxy and exposed through the surface
    When the caller fetches the agent card for surface "alpha"
    Then the response status is 200
    And the agent card describes A2A proxy "worker"
    And the agent card url points to the surface Access Point
    And non-A2A managed agent "bravo" was not called

  Scenario: Caller transport headers are not forwarded to the Target service
    When the caller sends an A2A message/send request to surface "alpha" with text "hello worker" and header "x-agent-session-id" set to "session-123"
    Then the response status is 200
    And non-A2A managed agent "bravo" received text "hello worker"
    And non-A2A managed agent "bravo" did not receive header "x-agent-session-id"
