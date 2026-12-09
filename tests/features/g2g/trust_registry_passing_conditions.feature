@managed-mediator
Feature: A trust registry stays connected through passing conditions
  A gateway reaches a trust registry through its connection point, over the mediator. A report
  of a passing condition, such as a full queue at the mediator or the mediator closing a
  websocket another one replaced, leaves the registry connected and answering. Only a refusal
  that turns the gateway away marks the registry failed.

  Scenario: A trust registry stays connected when its mediator queue is full
    Given a fabric with 1 gateway
    And gateway 1 is connected to a trust registry through its connection point
    When the trust registry reports "e.p.limits.queue.peer" to gateway 1
    Then gateway 1 counts the mediator limiting the trust registry as "queue_full"
    And gateway 1 keeps the trust registry connected
    And gateway 1 still gets answers from the trust registry

  Scenario: A trust registry stays connected when a replaced websocket is closed
    Given a fabric with 1 gateway
    And gateway 1 is connected to a trust registry through its connection point
    When the trust registry reports "w.websocket.duplicate-channel" to gateway 1
    Then gateway 1 keeps the trust registry connected
    And gateway 1 still gets answers from the trust registry

  Scenario: A trust registry that turns the gateway away is marked failed
    Given a fabric with 1 gateway
    And gateway 1 is connected to a trust registry through its connection point
    When the trust registry reports "e.p.rejected" to gateway 1
    Then gateway 1 shows the trust registry as "failed"
