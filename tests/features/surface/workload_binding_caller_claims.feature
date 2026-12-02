Feature: Workload Binding caller claims
  A Transit Point's Workload Binding carries the caller claims it names from the caller's
  token to the Transit Point's policy. A claim is named by its top-level name or by a dot
  path into the token, such as "realm_access.roles".

  Background:
    Given A2A surface "oxygen" is defined for route "/oxygen" with managed agent "charlie" as its target
    And the surface requires "JWT Bearer" source authentication
    And Transit Point "alpha" routes to MCP server "bravo"
    And MCP server "bravo" publishes a tool catalog
    And Transit Point "alpha" requires a transit token
    And Transit Point "alpha" binds the caller claim "realm_access.roles"
    And Transit Point "alpha" has a policy that allows only callers whose caller claim "realm_access.roles" lists "editor"

  Scenario: A Transit Point policy allows a caller by a claim nested in the caller's token
    Given managed agent "charlie" holds the transit token the Access Point issued for caller "alice" whose token lists "editor" in "realm_access.roles"
    When managed agent "charlie" asks for available tools through Transit Point "alpha" with its transit token
    Then the response status is 200
    And MCP server "bravo" received MCP method "tools/list"

  Scenario: A Transit Point policy refuses a caller whose nested claim does not list the value
    Given managed agent "charlie" holds the transit token the Access Point issued for caller "bob" whose token lists "viewer" in "realm_access.roles"
    When managed agent "charlie" asks for available tools through Transit Point "alpha" with its transit token
    Then the response status is 403
    And MCP server "bravo" was not called

  Scenario: A caller claim path with an empty segment is refused
    When the operator saves Transit Point "alpha" binding the caller claim "realm_access..roles"
    Then the admin API response status is 400
    And the admin API error response mentions "realm_access..roles"
