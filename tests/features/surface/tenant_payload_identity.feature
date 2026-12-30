Feature: A payload identity belongs to the tenant of the surface that read it
  A caller's identity fields are only a claim. The same fields sent to surfaces of two tenants,
  or to a tenant's surface and an appliance one, are different identities, so a caller cannot take
  another tenant's agent DID by repeating its fields. Surfaces of one tenant, and appliance
  surfaces, share an identity.

  Background:
    Given A2A surface "alpha" exists for route "/example" with managed agent "bravo" as its target
    And surface "alpha" requires "API Key" source authentication
    And surface "alpha" maps inbound header "x-agent-id" to A2A metadata field "agent_id"
    And surface "alpha" maps inbound header "x-tenant-id" to A2A metadata field "tenant_id"
    And surface "alpha" derives inbound identity from mapped A2A metadata fields "agent_id" and "tenant_id"

  Scenario: The same identity fields on two tenants' surfaces are two identities
    Given a copy of the surface on route "/example/beta" is owned by tenant "tenant-a"
    And a copy of the surface on route "/example/gamma" is owned by tenant "tenant-b"
    And the caller has sent mapped identity headers to the copy on route "/example/beta"
    When the caller sends mapped identity headers to the copy on route "/example/gamma"
    Then managed agent "bravo" received two forwarded requests with VPs proving different caller Agent DIDs

  Scenario: The same identity fields on a tenant's surface and an appliance surface are two identities
    Given a copy of the surface on route "/example/beta" is owned by tenant "tenant-a"
    And the caller has sent an A2A message/send request to surface "alpha" with a valid API key and mapped identity headers
    When the caller sends mapped identity headers to the copy on route "/example/beta"
    Then managed agent "bravo" received two forwarded requests with VPs proving different caller Agent DIDs

  Scenario: Two surfaces of one tenant share the identity
    Given a copy of the surface on route "/example/beta" is owned by tenant "tenant-a"
    And a copy of the surface on route "/example/gamma" is owned by tenant "tenant-a"
    And the caller has sent mapped identity headers to the copy on route "/example/beta"
    When the caller sends mapped identity headers to the copy on route "/example/gamma"
    Then managed agent "bravo" received two forwarded requests with VPs proving the same caller Agent DID

  Scenario: Two appliance surfaces share the identity
    Given a copy of the surface on route "/example/beta" is owned by the appliance
    And the caller has sent an A2A message/send request to surface "alpha" with a valid API key and mapped identity headers
    When the caller sends mapped identity headers to the copy on route "/example/beta"
    Then managed agent "bravo" received two forwarded requests with VPs proving the same caller Agent DID
