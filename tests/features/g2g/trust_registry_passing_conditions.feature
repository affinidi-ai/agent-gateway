@managed-mediator
Feature: A trust registry stays connected through passing conditions
  A gateway reaches a trust registry through its connection point, over the mediator. A report
  of a passing condition, such as a full queue or the mediator closing a websocket another one
  replaced, leaves the registry connected and answering. Only a refusal that turns the gateway
  away marks the registry failed. The mediator limit metric counts only the mediator's own
  limits, not one the registry reports.

  Scenario: A trust registry that limits the gateway stays connected and is not counted as the mediator
    Given a fabric with 1 gateway
    And gateway 1 is connected to a trust registry through its connection point
    When the trust registry reports "e.p.limits.queue.peer" to the gateway
    Then gateway 1 still gets answers from the trust registry
    And gateway 1 keeps the trust registry connected
    And gateway 1 does not count the mediator limiting the trust registry as "queue_full"

  Scenario: A trust registry the mediator limits stays connected and is counted as the mediator
    Given a fabric with 1 gateway
    And the mediator holds at most 2 messages from one sender for one recipient
    And gateway 1 is connected to a trust registry through its connection point
    And the trust registry has stopped collecting its messages
    When gateway 1 sends the trust registry 5 queries at once
    Then gateway 1 counts the mediator limiting the trust registry as "queue_full"
    And gateway 1 keeps the trust registry connected

  Scenario: A trust registry that itself sends the gateway a replaced-websocket warning stays connected
    Given a fabric with 1 gateway
    And gateway 1 is connected to a trust registry through its connection point
    When the trust registry reports "w.websocket.duplicate-channel" to the gateway
    Then gateway 1 still gets answers from the trust registry
    And gateway 1 keeps the trust registry connected

  Scenario: A trust registry that turns the gateway away is marked failed
    Given a fabric with 1 gateway
    And gateway 1 is connected to a trust registry through its connection point
    When the trust registry reports "e.p.rejected" to the gateway
    Then gateway 1 shows the trust registry as "failed"
