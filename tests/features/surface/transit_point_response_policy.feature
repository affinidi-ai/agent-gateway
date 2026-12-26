Feature: Transit Point response policies on streamed answers
  A Transit Point's response policy reads an answer its Target framed as an event
  stream event by event, as it reads a JSON answer, and the managed agent gets only
  the lines of the stream the policy read. Without a response policy the answer
  goes back as the Target sent it.

  Background:
    Given an A2A surface targeting managed agent "bravo"
    And the surface has a transit point "tr1" to external agent "charlie"

  Scenario: A Transit Point's response policy refuses a streamed answer whose last event names a secret
    Given external agent "charlie" answers with an event stream whose last event names a secret
    And Transit Point "tr1" has a response policy that denies an answer naming a secret
    And the VP Audit Log keeps every audit event
    When managed agent "bravo" sends a streaming message through Transit Point "tr1"
    Then the response status is 403
    And the response says "Response blocked by transit-point policy"
    And the response does not say "s3cr3t"
    And external agent "charlie" received a forwarded request
    And the VP Audit Log records a response policy "deny"

  Scenario: A Transit Point's response policy lets a streamed answer through without the lines it did not read
    Given external agent "charlie" answers with an event stream carrying the comment "unchecked-note"
    And Transit Point "tr1" has a response policy that denies an answer naming a secret
    And the VP Audit Log keeps every audit event
    When managed agent "bravo" sends a streaming message through Transit Point "tr1"
    Then the response status is 200
    And the response content type is "text/event-stream"
    And the response says "delivered"
    And the response does not say "unchecked-note"
    And the VP Audit Log records a response policy "allow"

  Scenario: A streamed answer passes a Transit Point with no response policy as the Target sent it
    Given external agent "charlie" answers with an event stream carrying the comment "unchecked-note"
    When managed agent "bravo" sends a streaming message through Transit Point "tr1"
    Then the response status is 200
    And the response content type is "text/event-stream"
    And the response says "delivered"
    And the response says "unchecked-note"
