Feature: RBAC configuration at startup
  The gateway refuses to start when rbac.json exists but cannot be used, rather than running on
  the built-in permissions in its place, and its output names the file's problem. A missing
  rbac.json starts the gateway on the built-in permissions with a warning. Role names are
  exactly administrator, poweruser or user, in lower case.

  Scenario: An rbac.json that names a role in the wrong case stops the gateway at startup
    Given the "Administrator" role is granted "users.edit"
    When the gateway tries to start
    Then the gateway refuses to start, naming "users.edit"

  Scenario: An rbac.json that names an unknown role stops the gateway at startup
    Given the "root" role is granted "users.edit"
    When the gateway tries to start
    Then the gateway refuses to start, naming "root"

  Scenario: An rbac.json that is not valid JSON stops the gateway at startup
    Given rbac.json is not valid JSON
    When the gateway tries to start
    Then the gateway refuses to start, naming "Failed to parse RBAC config"

  Scenario: A missing rbac.json starts the gateway on the built-in permissions with a warning
    Given there is no rbac.json
    When the gateway starts
    Then the gateway log has a warning containing "not found, using the built-in default permissions"
