Feature: The identity on a Fabric answer is audited by the calling gateway
  A surface whose Target or Transit Point is a surface on a paired gateway checks
  the identity presentation that gateway attaches to its managed agent's answer.
  The VP Audit Log of the calling gateway records an answer it can attribute to
  the answering agent, and records why when it cannot.

  Scenario: An answer carrying an identity presentation issued by the answering gateway is recorded as verified
    Given a fabric with 2 gateways
    And gateway 2 has an A2A surface "alpha" targeting managed agent "bravo"
    And gateway 2 surface "alpha" has managed identity enabled
    And managed agent "bravo" response contains the agent-identity extension
    And gateway 1 has an A2A surface "charlie" forwarding over fabric to gateway 2 surface "alpha"
    And gateway 1 surface "charlie" has managed identity enabled
    And the VP Audit Log of gateway 1 keeps every audit event
    When the caller sends a Fabric A2A request through gateway 1 surface "charlie"
    Then the response status is 200
    And the VP Audit Log of gateway 1 records a verified identity binding issued by gateway 2
    And the VP Audit Log of gateway 1 records the identity presentation received on the answer
    And the VP Audit Log of gateway 1 records the answer's identity under the trace id of the request

  Scenario: An answer's identity presentation is addressed to the calling gateway
    Given a fabric with 2 gateways
    And gateway 2 has an A2A surface "alpha" targeting managed agent "bravo"
    And gateway 2 surface "alpha" has managed identity enabled
    And managed agent "bravo" response contains the agent-identity extension
    And gateway 1 has an A2A surface "charlie" forwarding over fabric to gateway 2 surface "alpha"
    And gateway 1 surface "charlie" has managed identity enabled
    And the VP Audit Log of gateway 1 keeps every audit event
    When the caller sends a Fabric A2A request through gateway 1 surface "charlie"
    Then the response status is 200
    And the VP Audit Log of gateway 1 records the identity presentation received on the answer addressed to gateway 1

  Scenario: An answer whose identity presentation is addressed to another Connection Point is refused
    Given a fabric with 2 gateways
    And gateway 2 has an A2A surface "alpha" targeting managed agent "bravo"
    And managed agent "bravo" response contains an identity presentation addressed to another Connection Point
    And gateway 1 has an A2A surface "charlie" forwarding over fabric to gateway 2 surface "alpha"
    And gateway 1 surface "charlie" has managed identity enabled
    And gateway 1 trusts the issuer of the identity presentation of managed agent "bravo" on its connection with gateway 2
    And the VP Audit Log of gateway 1 keeps every audit event
    When the caller sends a Fabric A2A request through gateway 1 surface "charlie"
    Then the response status is 502
    And the response does not say "agent output"
    And the VP Audit Log of gateway 1 records a failed identity binding because "its identity presentation is addressed to another Connection Point"

  Scenario: A Transit Point refuses an answer whose identity presentation is addressed to another Connection Point
    Given a fabric with 2 gateways
    And gateway 2 has an A2A surface "alpha" targeting managed agent "bravo"
    And managed agent "bravo" response contains an identity presentation addressed to another Connection Point
    And gateway 1 has an A2A surface "charlie" targeting managed agent "delta"
    And surface "charlie" has A2A Transit Point "tr1" over Fabric to gateway 2 surface "alpha"
    And gateway 1 surface "charlie" has managed identity enabled
    And gateway 1 trusts the issuer of the identity presentation of managed agent "bravo" on its connection with gateway 2
    And the VP Audit Log of gateway 1 keeps every audit event
    When managed agent "delta" sends an A2A message/send request through Transit Point "tr1"
    Then the response status is 502
    And the response does not say "agent output"
    And the VP Audit Log of gateway 1 records a failed identity binding because "its identity presentation is addressed to another Connection Point"

  Scenario: An answer whose identity presentation names no receiver is refused
    Given a fabric with 2 gateways
    And gateway 2 has an A2A surface "alpha" targeting managed agent "bravo"
    And managed agent "bravo" response contains an identity presentation that names no receiver
    And gateway 1 has an A2A surface "charlie" forwarding over fabric to gateway 2 surface "alpha"
    And gateway 1 surface "charlie" has managed identity enabled
    And gateway 1 trusts the issuer of the identity presentation of managed agent "bravo" on its connection with gateway 2
    And the VP Audit Log of gateway 1 keeps every audit event
    When the caller sends a Fabric A2A request through gateway 1 surface "charlie"
    Then the response status is 502
    And the response does not say "agent output"
    And the VP Audit Log of gateway 1 records a failed identity binding because "its identity presentation names no receiver"

  Scenario: An answer whose identity presentation the calling gateway already accepted is refused
    Given a fabric with 2 gateways
    And gateway 2 has an A2A surface "alpha" targeting managed agent "bravo"
    And gateway 1 has an A2A surface "charlie" forwarding over fabric to gateway 2 surface "alpha"
    And gateway 1 surface "charlie" has managed identity enabled
    And managed agent "bravo" response contains an identity presentation addressed to gateway 1
    And gateway 1 trusts the issuer of the identity presentation of managed agent "bravo" on its connection with gateway 2
    And the VP Audit Log of gateway 1 keeps every audit event
    And the caller has sent a Fabric A2A request through gateway 1 surface "charlie"
    When the caller sends a Fabric A2A request through gateway 1 surface "charlie"
    Then the response status is 502
    And the response does not say "agent output"
    And the VP Audit Log of gateway 1 records that a Fabric request to surface "charlie" was refused with reason "extension_rejected"

  Scenario: A legacy pairing obtains the answering gateway's issuer DID on the first answer
    Given a fabric with 2 gateways
    And gateway 1 has an A2A surface "alpha" targeting managed agent "bravo"
    And gateway 1 surface "alpha" has managed identity enabled
    And managed agent "bravo" response contains the agent-identity extension
    And gateway 2 has an A2A surface "charlie" forwarding over fabric to gateway 1 surface "alpha"
    And gateway 2 surface "charlie" has managed identity enabled
    And the VP Audit Log of gateway 2 keeps every audit event
    And gateway 2 has no issuer DID recorded for gateway 1
    When the caller sends a Fabric A2A request through gateway 2 surface "charlie"
    Then the response status is 200
    And gateway 2 has recorded gateway 1's gateway DID as the issuer DID of gateway 1
    And the VP Audit Log of gateway 2 records a verified identity binding issued by gateway 1

  Scenario: An answer whose issuer is not trusted on the connection is refused
    Given a fabric with 2 gateways
    And gateway 2 has an A2A surface "alpha" targeting managed agent "bravo"
    And gateway 2 surface "alpha" has managed identity enabled
    And managed agent "bravo" response contains the agent-identity extension
    And gateway 1 has an A2A surface "charlie" forwarding over fabric to gateway 2 surface "alpha"
    And gateway 1 surface "charlie" has managed identity enabled
    And gateway 1 has recorded "did:example:another-gateway" as the issuer DID of gateway 2
    And the VP Audit Log of gateway 1 keeps every audit event
    When the caller sends a Fabric A2A request through gateway 1 surface "charlie"
    Then the response status is 502
    And the VP Audit Log of gateway 1 records a failed identity binding because "its issuer is not trusted on that connection"
    And the VP Audit Log of gateway 1 records no identity presentation received on the answer

  Scenario: An answer whose issuer the operator trusts on the connection is recorded as verified
    Given a fabric with 2 gateways
    And gateway 2 has an A2A surface "alpha" targeting managed agent "bravo"
    And gateway 2 surface "alpha" has managed identity enabled
    And managed agent "bravo" response contains the agent-identity extension
    And gateway 1 has an A2A surface "charlie" forwarding over fabric to gateway 2 surface "alpha"
    And gateway 1 surface "charlie" has managed identity enabled
    And gateway 1 has recorded "did:example:another-gateway" as the issuer DID of gateway 2
    And gateway 1 trusts gateway 2's gateway DID as an issuer of its connection with gateway 2
    And the VP Audit Log of gateway 1 keeps every audit event
    When the caller sends a Fabric A2A request through gateway 1 surface "charlie"
    Then the response status is 200
    And the VP Audit Log of gateway 1 records a verified identity binding issued by gateway 2

  Scenario: An answer to a surface with a fixed managed identity is recorded as verified
    Given a fabric with 2 gateways
    And gateway 2 has an A2A surface "alpha" targeting managed agent "bravo"
    And gateway 2 surface "alpha" has managed identity enabled
    And managed agent "bravo" response contains the agent-identity extension
    And gateway 1 has an A2A surface "charlie" forwarding over fabric to gateway 2 surface "alpha"
    And gateway 1 surface "charlie" takes its managed identity from the fixed DID "did:example:charlie-agent"
    And the VP Audit Log of gateway 1 keeps every audit event
    When the caller sends a Fabric A2A request through gateway 1 surface "charlie"
    Then the response status is 200
    And the VP Audit Log of gateway 1 records a verified identity binding issued by gateway 2
    And the VP Audit Log of gateway 1 records the identity presentation received on the answer

  Scenario: An answer carrying the agent identity without a presentation records no identity for the answer
    Given a fabric with 2 gateways
    And gateway 2 has an A2A surface "alpha" targeting managed agent "bravo"
    And managed agent "bravo" response contains the agent-identity extension
    And gateway 1 has an A2A surface "charlie" forwarding over fabric to gateway 2 surface "alpha"
    And gateway 1 surface "charlie" has managed identity enabled
    And the VP Audit Log of gateway 1 keeps every audit event
    When the caller sends a Fabric A2A request through gateway 1 surface "charlie"
    Then the response status is 200
    And the VP Audit Log of gateway 1 records no identity binding for the answer
    And the VP Audit Log of gateway 1 records no identity presentation received on the answer

  Scenario: An MCP answer's identity presentation is addressed to the calling gateway
    Given a fabric with 2 gateways
    And gateway 2 has an MCP surface "alpha" targeting MCP server "bravo"
    And gateway 2 surface "alpha" has managed identity enabled
    And MCP server "bravo" response contains the agent-identity extension
    And gateway 1 has an MCP surface "charlie" forwarding over fabric to gateway 2 surface "alpha"
    And gateway 1 surface "charlie" has managed identity enabled
    And the VP Audit Log of gateway 1 keeps every audit event
    When the caller invokes MCP tool "get_news" through gateway 1 surface "charlie"
    Then the response status is 200
    And the VP Audit Log of gateway 1 records a verified identity binding issued by gateway 2
    And the VP Audit Log of gateway 1 records the identity presentation received on the answer addressed to gateway 1

  Scenario: An MCP answer whose identity presentation is addressed to another Connection Point is refused
    Given a fabric with 2 gateways
    And gateway 2 has an MCP surface "alpha" targeting MCP server "bravo"
    And MCP server "bravo" response contains an identity presentation addressed to another Connection Point
    And gateway 1 has an MCP surface "charlie" forwarding over fabric to gateway 2 surface "alpha"
    And gateway 1 surface "charlie" has managed identity enabled
    And gateway 1 trusts the issuer of the identity presentation of MCP server "bravo" on its connection with gateway 2
    And the VP Audit Log of gateway 1 keeps every audit event
    When the caller invokes MCP tool "get_news" through gateway 1 surface "charlie"
    Then the response status is 502
    And the response does not say "tool output"
    And the VP Audit Log of gateway 1 records a failed identity binding because "its identity presentation is addressed to another Connection Point"

  Scenario: An answer whose identity presentation would take too much work to canonicalise is refused
    Given a fabric with 2 gateways
    And gateway 2 has an A2A surface "alpha" targeting managed agent "bravo"
    And managed agent "bravo" response contains an identity presentation carrying 8 unsigned blank nodes that cannot be told apart
    And gateway 1 has an A2A surface "charlie" forwarding over fabric to gateway 2 surface "alpha"
    And gateway 1 surface "charlie" has managed identity enabled
    And gateway 1 trusts the issuer of the identity presentation of managed agent "bravo" on its connection with gateway 2
    And the VP Audit Log of gateway 1 keeps every audit event
    When the caller sends a Fabric A2A request through gateway 1 surface "charlie"
    Then the response status is 502
    And the VP Audit Log of gateway 1 records a failed identity binding because "its identity presentation would take more work to canonicalise than the gateway allows"
