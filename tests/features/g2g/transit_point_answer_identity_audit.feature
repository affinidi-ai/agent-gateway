Feature: The identity on a Transit Point's Fabric answer is audited by the calling gateway
  A surface with a managed identity whose managed agent calls a surface on a
  paired gateway through a Transit Point checks the identity presentation that
  gateway attaches to the answer, as it does for an answer from its Target. The
  VP Audit Log of the calling gateway records an answer it can attribute to the
  answering agent, and the answer is refused when it cannot.

  Scenario: A Transit Point answer carrying an identity presentation issued by the answering gateway is recorded as verified
    Given a fabric with 2 gateways
    And gateway 2 has an A2A surface "alpha" targeting managed agent "bravo"
    And gateway 2 surface "alpha" has managed identity enabled
    And managed agent "bravo" response contains the agent-identity extension
    And gateway 1 has an A2A surface "charlie" targeting managed agent "delta"
    And gateway 1 surface "charlie" has managed identity enabled
    And surface "charlie" has A2A Transit Point "to-alpha" over Fabric to gateway 2 surface "alpha"
    And the VP Audit Log of gateway 1 keeps every audit event
    When managed agent "delta" sends an A2A message/send request through Transit Point "to-alpha"
    Then the response status is 200
    And the VP Audit Log of gateway 1 records a verified identity binding issued by gateway 2
    And the VP Audit Log of gateway 1 records the identity presentation received on the answer addressed to gateway 1
    And the VP Audit Log of gateway 1 records the answer's identity under the trace id of the request

  Scenario: A Transit Point answer whose issuer is not trusted on the connection is refused
    Given a fabric with 2 gateways
    And gateway 2 has an A2A surface "alpha" targeting managed agent "bravo"
    And gateway 2 surface "alpha" has managed identity enabled
    And managed agent "bravo" response contains the agent-identity extension
    And gateway 1 has an A2A surface "charlie" targeting managed agent "delta"
    And gateway 1 surface "charlie" has managed identity enabled
    And surface "charlie" has A2A Transit Point "to-alpha" over Fabric to gateway 2 surface "alpha"
    And gateway 1 has recorded "did:example:another-gateway" as the issuer DID of gateway 2
    And the VP Audit Log of gateway 1 keeps every audit event
    When managed agent "delta" sends an A2A message/send request through Transit Point "to-alpha"
    Then the response status is 502
    And the VP Audit Log of gateway 1 records a failed identity binding because "its issuer is not trusted on that connection"
    And the VP Audit Log of gateway 1 records no identity presentation received on the answer

  Scenario: A Transit Point answer whose identity presentation is addressed to another Connection Point is refused
    Given a fabric with 2 gateways
    And gateway 2 has an A2A surface "alpha" targeting managed agent "bravo"
    And managed agent "bravo" response contains an identity presentation addressed to another Connection Point
    And gateway 1 has an A2A surface "charlie" targeting managed agent "delta"
    And gateway 1 surface "charlie" has managed identity enabled
    And surface "charlie" has A2A Transit Point "to-alpha" over Fabric to gateway 2 surface "alpha"
    And gateway 1 trusts the issuer of the identity presentation of managed agent "bravo" on its connection with gateway 2
    And the VP Audit Log of gateway 1 keeps every audit event
    When managed agent "delta" sends an A2A message/send request through Transit Point "to-alpha"
    Then the response status is 502
    And the response does not say "agent output"
    And the VP Audit Log of gateway 1 records a failed identity binding because "its identity presentation is addressed to another Connection Point"

  Scenario: A Transit Point answer carrying the agent identity without a presentation records no identity for the answer
    Given a fabric with 2 gateways
    And gateway 2 has an A2A surface "alpha" targeting managed agent "bravo"
    And managed agent "bravo" response contains the agent-identity extension
    And gateway 1 has an A2A surface "charlie" targeting managed agent "delta"
    And gateway 1 surface "charlie" has managed identity enabled
    And surface "charlie" has A2A Transit Point "to-alpha" over Fabric to gateway 2 surface "alpha"
    And the VP Audit Log of gateway 1 keeps every audit event
    When managed agent "delta" sends an A2A message/send request through Transit Point "to-alpha"
    Then the response status is 200
    And the VP Audit Log of gateway 1 records no identity binding for the answer

  Scenario: A modern MCP Transit Point answer carrying an identity presentation issued by the answering gateway is recorded as verified
    Given a fabric with 2 gateways
    And gateway 2 has an MCP surface "alpha" targeting MCP server "bravo"
    And gateway 2 surface "alpha" has managed identity enabled
    And MCP server "bravo" answers modern tool calls with the agent-identity extension
    And gateway 1 has an MCP surface "charlie" targeting MCP server "delta"
    And gateway 1 surface "charlie" has managed identity enabled
    And surface "charlie" has MCP Transit Point "to-alpha" over Fabric to gateway 2 surface "alpha"
    And the VP Audit Log of gateway 1 keeps every audit event
    When MCP server "delta" invokes MCP tool "get_news" through Transit Point "to-alpha" using protocol version "2026-07-28"
    Then the response status is 200
    And the VP Audit Log of gateway 1 records a verified identity binding issued by gateway 2

  Scenario: A modern MCP Transit Point answer whose issuer is not trusted on the connection is refused
    Given a fabric with 2 gateways
    And gateway 2 has an MCP surface "alpha" targeting MCP server "bravo"
    And gateway 2 surface "alpha" has managed identity enabled
    And MCP server "bravo" answers modern tool calls with the agent-identity extension
    And gateway 1 has an MCP surface "charlie" targeting MCP server "delta"
    And gateway 1 surface "charlie" has managed identity enabled
    And surface "charlie" has MCP Transit Point "to-alpha" over Fabric to gateway 2 surface "alpha"
    And gateway 1 has recorded "did:example:another-gateway" as the issuer DID of gateway 2
    And the VP Audit Log of gateway 1 keeps every audit event
    When MCP server "delta" invokes MCP tool "get_news" through Transit Point "to-alpha" using protocol version "2026-07-28"
    Then the response status is 502
    And the response does not say "tool output"
    And the VP Audit Log of gateway 1 records a failed identity binding because "its issuer is not trusted on that connection"
