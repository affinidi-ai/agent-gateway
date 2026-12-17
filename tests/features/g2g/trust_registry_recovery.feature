@managed-mediator
Feature: A trust registry recovers by itself from a temporary failure
  A trust registry marked failed for a temporary reason, such as a mediator that stopped
  answering for a while, is retried in the background and connected again with no reconnect
  from the operator, also after the gateway restarts. A registry that turned the gateway away
  stays failed until the operator reconnects it.

  Scenario: A trust registry failed for a temporary reason is connected again after a restart
    Given a fabric with 1 gateway
    And gateway 1 is connected to a trust registry through its connection point
    When gateway 1 restarts with the trust registry failed for a temporary reason
    Then gateway 1 shows the trust registry as "connected"
    And gateway 1 still gets answers from the trust registry

  Scenario: A trust registry that turned the gateway away stays failed after a restart
    Given a fabric with 1 gateway
    And gateway 1 is connected to a trust registry through its connection point
    When gateway 1 restarts with the trust registry failed by a rejection
    Then gateway 1 keeps the trust registry failed
