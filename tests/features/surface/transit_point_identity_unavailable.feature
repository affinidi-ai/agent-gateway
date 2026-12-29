Feature: Transit Point whose managed-agent identity cannot be checked
  A Transit Point whose identity schema or rules cannot be compiled refuses its requests. It never
  forwards them without the identity check.

  Background:
    Given A2A surface "alpha" is defined for route "/example" with managed agent "bravo" as its target

  Scenario: A Transit Point with an identity schema that cannot be compiled refuses the request
    Given surface "alpha" has A2A Transit Point "tr1" to external agent "delta"
    And transit point "tr1" has a managed-agent identity schema that cannot be compiled
    And transit point "tr1" maps managed-agent header "x-agent-id" to A2A metadata field "agentId"
    When managed agent "bravo" sends an A2A message/send request through Transit Point "tr1" with header "x-agent-id" set to "bravo-7"
    Then the response status is 503
    And external agent "delta" was not called
