Feature: Connection Point invitation secret

  A Connection Point's invitation secret lets whoever holds it, with the invitation link, connect
  to the gateway. Creating the Connection Point is the only time the gateway shows it. Reading the
  Connection Point afterwards, as any signed-in operator who may view gateways, never returns it.

  Scenario: An operator with the user role reads a Connection Point without its secret
    Given a fabric with 1 gateway
    And gateway 1 has a Connection Point whose secret is "g2g-bdd-connection-secret"
    When an operator with the "user" role reads the Connection Point of gateway 1
    Then the Connection Point is served without its secret
