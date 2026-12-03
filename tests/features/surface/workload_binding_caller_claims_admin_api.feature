Feature: Workload Binding caller claims in the admin API
  A save refuses a caller claim path the gateway could never match.

  Background:
    Given A2A surface "oxygen" is defined for route "/oxygen" with managed agent "charlie" as its target
    And Transit Point "alpha" routes to MCP server "bravo"

  Scenario: A caller claim path with an empty segment is refused
    When the operator saves Transit Point "alpha" binding the caller claim "realm_access..roles"
    Then the admin API response status is 400
    And the admin API error response mentions "realm_access..roles"
