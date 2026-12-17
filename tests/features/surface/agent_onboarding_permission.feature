Feature: Onboarding an agent needs the identity.issue permission
  `POST /agents-api/v1/onboard` issues an agent identity from the identity fields it is sent, as
  `POST /v1/identity/issue` does, and needs the same `identity.issue` permission. A caller without
  a dashboard session is refused with 401, and an operator or a personal access token without the
  permission with 403, and none of them is issued an identity.

  Scenario: A caller without a dashboard session cannot onboard an agent
    When a caller without a dashboard session onboards an agent
    Then the response status is 401
    And the Identities dashboard lists no identity

  Scenario: An operator without the identity.issue permission cannot onboard an agent
    Given operator "pete" has the "poweruser" role
    When operator "pete" onboards an agent
    Then the admin API response status is 403
    And the Identities dashboard lists no identity

  Scenario: A personal access token without the identity.issue scope cannot onboard an agent
    Given operator "ada" has the "administrator" role
    And operator "ada" holds a personal access token with scopes "surfaces.view"
    When the personal access token onboards an agent
    Then the admin API response status is 403
    And the Identities dashboard lists no identity

  Scenario: An operator with the identity.issue permission onboards an agent
    Given operator "ada" has the "administrator" role
    When operator "ada" onboards an agent
    Then the admin API response status is 200
    And the Identities dashboard lists the onboarded agent's DID

  Scenario: A personal access token with the identity.issue scope onboards an agent
    Given operator "ada" has the "administrator" role
    And operator "ada" holds a personal access token with scopes "identity.issue"
    When the personal access token onboards an agent
    Then the admin API response status is 200
    And the Identities dashboard lists the onboarded agent's DID
