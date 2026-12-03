Feature: Workload Binding caller claims over Fabric
  A Transit Point that forwards over Fabric binds the caller claims its Workload
  Binding lists, a nested one by its dot path, into the presentation the partner
  gateway's agent receives, and no other claim of the caller's token.

  Scenario: A nested caller claim reaches a partner's agent under its dot path
    Given a fabric with 2 gateways
    And gateway 1 has an A2A surface "alpha" targeting managed agent "bravo"
    And gateway 2 has an A2A surface "echo" targeting managed agent "foxtrot"
    And surface "alpha" requires "JWT Bearer" source authentication
    And surface "alpha" has A2A Transit Point "to-echo" over Fabric to gateway 2 surface "echo"
    And gateway 1 surface "alpha" has managed identity enabled
    And managed agent "bravo" response contains the agent-identity extension
    And Transit Point "to-echo" requires a transit token
    And Transit Point "to-echo" binds the caller claim "realm_access.roles"
    And caller "alice" whose token lists "editor" in "realm_access.roles" has sent an A2A request through gateway 1 surface "alpha"
    When managed agent "bravo" calls Transit Point "to-echo" with the transit token it received
    Then the response status is 200
    And managed agent "foxtrot" received a presentation binding the caller claim "realm_access.roles" listing "editor"
    And managed agent "foxtrot" received a presentation binding no other caller claim
