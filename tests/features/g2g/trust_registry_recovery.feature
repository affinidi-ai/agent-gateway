@managed-mediator
Feature: A trust registry recovers by itself from a temporary failure
  A trust registry marked failed for a temporary reason, such as a mediator that stopped
  answering for a while, is retried in the background and connected again with no reconnect
  from the operator, also after the gateway restarts. A registry that turned the gateway away
  stays failed until the operator reconnects it.

  Scenario: A trust registry whose mediator goes down is marked failed
    Given a fabric with 1 gateway
    And gateway 1 is connected to a trust registry through its connection point
    When the mediator stops
    Then gateway 1 marks the trust registry failed while the mediator is down

  Scenario: A trust registry marked failed while its mediator was down is connected again by itself
    Given a fabric with 1 gateway
    And gateway 1 is connected to a trust registry through its connection point
    And the mediator is down and gateway 1 has marked the trust registry failed
    When the mediator starts again
    Then gateway 1 connects the trust registry again by itself
    And gateway 1 still gets answers from the trust registry

  Scenario: A trust registry failed for a temporary reason is connected again after a restart
    Given a fabric with 1 gateway
    And gateway 1 is connected to a trust registry through its connection point
    And gateway 1 stored the trust registry as failed for a temporary reason
    When gateway 1 restarts
    Then gateway 1 shows the trust registry as "connected"
    And gateway 1 still gets answers from the trust registry

  Scenario: A trust registry that turned the gateway away stays failed after a restart
    Given a fabric with 1 gateway
    And gateway 1 is connected to a trust registry through its connection point
    And gateway 1 stored the trust registry as failed by a rejection
    When gateway 1 restarts
    Then gateway 1 keeps the trust registry failed
