Feature: The Admin API answers on the first inbound Listener of each protocol
  The Admin API is served on the first inbound http Listener in gateway.json and the first
  inbound https Listener, and on no other Listener. A second inbound http Listener serves
  Access Points only, before and after a configuration reload.

  Background:
    Given an A2A surface targeting managed agent "bravo"
    And the gateway serves its dashboard
    And the gateway has a second inbound http Listener

  Scenario: A second inbound http Listener does not serve the Admin API
    When a browser opens "/api/v1/auth/mode" on the second inbound http Listener
    Then the response status is 404
    And the page says the Admin API path was not found

  Scenario: A second inbound http Listener does not serve the Admin API after a reload
    Given the operator has reloaded the configuration
    When a browser opens "/api/v1/auth/mode" on the second inbound http Listener
    Then the response status is 404
    And the page says the Admin API path was not found

  Scenario: The first inbound http Listener still serves the Admin API after a reload
    Given the operator has reloaded the configuration
    When a browser opens "/api/v1/auth/mode"
    Then the response status is 200
