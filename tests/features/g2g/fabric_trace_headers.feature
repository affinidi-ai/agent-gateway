Feature: Trace headers a Fabric receive sends its Managed Agent
  A gateway that receives a request over the Fabric sends its Managed Agent the
  trace it continues, never trace headers the caller or the sending gateway
  chose: exactly one X-Gateway-Trace-Id, in the 32 hexadecimal digit form, and
  none of the caller's traceparent or tracestate. A surface that terminates
  the trace id sends none of the caller's trace id at all.

  Scenario: A Fabric receive gives its Managed Agent one trace id of its own
    Given a fabric with 2 gateways
    And gateway 2 has an A2A surface "alpha" targeting managed agent "bravo"
    And gateway 1 has an A2A surface "charlie" forwarding over fabric to gateway 2 surface "alpha"
    When the caller sends a request to gateway 1 with X-Gateway-Trace-Id, traceparent and tracestate set
    Then managed agent "bravo" received exactly one X-Gateway-Trace-Id
    And managed agent "bravo" received the trace id in its 32 hex form
    And managed agent "bravo" did not receive the caller's traceparent or tracestate

  Scenario: A terminated Fabric receive gives its Managed Agent none of the caller's trace headers
    Given a fabric with 2 gateways
    And gateway 2 has an A2A surface "alpha" targeting managed agent "bravo"
    And gateway 1 has an A2A surface "charlie" forwarding over fabric to gateway 2 surface "alpha"
    And the surface on gateway 2 terminates the trace id
    When the caller sends a request to gateway 1 with X-Gateway-Trace-Id, traceparent and tracestate set
    Then managed agent "bravo" received exactly one X-Gateway-Trace-Id
    And managed agent "bravo" did not receive the caller's trace id
