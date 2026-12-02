Feature: Per-gateway mediators

  # The relay scenarios are @public-mediators: a mediator forwards only to
  # https URLs that resolve to public addresses, so it refuses the
  # http://localhost URL a BDD mediator advertises by default ("scheme not
  # allowed: http"). `make gw-e2e` runs them in their own pass and gives each mediator a
  # public https URL through scripts/g2g-tunnels.sh (needs ASP_PAT); without it a
  # local run skips them with a warning, and CI (G2G_REQUIRE_PUBLIC_MEDIATORS=1) fails,
  # except on fork and Dependabot pull requests, which cannot read the secret.
  # Gateways sharing one mediator are covered by
  # tests/features/g2g/federation.feature.

  @multi-mediator
  Scenario: Each side of a connection is homed on its own gateway's mediator
    Given a fabric with 2 gateways
    And gateway 1 uses mediator "M1"
    And gateway 2 uses mediator "M2"
    When the operator reads the Remote gateway records on both gateways
    Then gateway 1 and gateway 2 see each other as Active
    And gateway 2 reaches gateway 1 through mediator "M1"
    And gateway 1 reaches gateway 2 through mediator "M2"

  @public-mediators
  @multi-mediator
  Scenario: An A2A request relays from gateway 1 to gateway 2 when each gateway uses its own mediator
    Given a fabric with 2 gateways
    And gateway 1 uses mediator "M1"
    And gateway 2 uses mediator "M2"
    And gateway 2 has an A2A surface "alpha" targeting managed agent "bravo"
    And gateway 1 has an A2A surface "charlie" forwarding over fabric to gateway 2 surface "alpha"
    When the caller sends a Fabric A2A request through gateway 1 surface "charlie"
    Then managed agent "bravo" received the forwarded request with the original body
    And the response status is 200
    And the A2A response result matches managed agent "bravo" response result

  @public-mediators
  @multi-mediator
  Scenario: An A2A request relays from gateway 2 to gateway 1 when each gateway uses its own mediator
    Given a fabric with 2 gateways
    And gateway 1 uses mediator "M1"
    And gateway 2 uses mediator "M2"
    And gateway 1 has an A2A surface "alpha" targeting managed agent "bravo"
    And gateway 2 has an A2A surface "charlie" forwarding over fabric to gateway 1 surface "alpha"
    When the caller sends a Fabric A2A request through gateway 2 surface "charlie"
    Then managed agent "bravo" received the forwarded request with the original body
    And the response status is 200
    And the A2A response result matches managed agent "bravo" response result

  Scenario: OOB accept is rejected when the acceptor selects an unavailable mediator
    Given a fabric with 2 gateways
    And gateway 1 has an unavailable mediator "M1"
    And gateway 2 has published an OOB invitation for gateway 1
    When gateway 1 accepts the invitation using mediator "M1"
    Then the response status is 400
    And the response says "Selected mediator is unavailable"

  Scenario: OOB accept is rejected when the acceptor selects an unknown mediator
    Given a fabric with 2 gateways
    And gateway 2 has published an OOB invitation for gateway 1
    When gateway 1 accepts the invitation using an unknown mediator id
    Then the response status is 400
    And the response says "Mediator not found"
