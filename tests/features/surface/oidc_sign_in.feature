Feature: OpenID Connect sign-in
  In OIDC mode human users sign in to the dashboard at one OpenID provider. The gateway verifies
  the ID token the provider issues, admits only accounts that meet the tenant binding of oidc.json
  (unless it sets allow_any_account), and gives each account the role its role claim maps to, set
  again at every sign-in. An account becomes a human user at its first sign-in, approved and never
  the primary administrator, within the appliance's user limit. A refused sign-in hands the
  dashboard no session and stores no user. Deleting such a user keeps a disabled record under the
  provider account, so the account stays refused until an administrator restores it: an approval
  that does not ask to restore a deleted user is refused. The
  sign-in address, the provider's sign-in link and the callback answer only as a page the browser
  opens: another site that loads one as an image is refused and spends none of the sign-in budget.
  An oidc.json that writes the client secret into
  the file, misspells a setting or has no tenant binding stops startup, and so does one that opts
  out of the tenant binding but maps accounts of any tenant to a role with a pattern.

  Background:
    Given human users sign in with OpenID Connect

  Scenario: The dashboard learns that human users sign in with the provider named on the button
    When the dashboard asks how human users sign in
    Then human users sign in with "oidc" under the label "Example Directory"

  Scenario: A person whose role is mapped signs in and becomes a human user with that role
    When "mallory" signs in with OpenID Connect carrying the roles "gw-power"
    Then the response status is 200
    And the dashboard is handed a session
    And the session "mallory" was handed signs them in with the role "poweruser"

  Scenario: A role removed at the provider is removed at the next sign-in
    Given "mallory" has signed in with OpenID Connect carrying the roles "gw-admins"
    When "mallory" signs in with OpenID Connect carrying the roles "gw-all"
    Then the response status is 200
    And the session "mallory" was handed signs them in with the role "user"
    And human user "mallory" is stored once

  Scenario: An account outside the tenant binding is refused
    When "mallory" signs in with OpenID Connect from the organisation "org-other" carrying the roles "gw-admins"
    Then the response status is 403
    And the dashboard is handed no session
    And no human user is stored

  Scenario: An account whose role value has no mapping is refused, even one named like a gateway role
    When "mallory" signs in with OpenID Connect carrying the roles "administrator"
    Then the response status is 403
    And the dashboard is handed no session
    And no human user is stored

  Scenario: A sign-in finished in a browser that did not start it is refused
    When "mallory" finishes an OpenID Connect sign-in in a browser that did not start it
    Then the response status is 400
    And the dashboard is handed no session
    And no human user is stored

  Scenario: Another site that loads the sign-in address as an image is refused
    When another site loads the sign-in address as an image
    Then the response status is 400

  Scenario: Loading the sign-in address as an image spends none of the sign-in budget
    Given another site has loaded the sign-in address as an image 10 times
    When the browser starts a sign-in from the login button
    Then the browser is sent to the provider

  Scenario: Loading the sign-in link or the callback as an image spends none of the sign-in budget
    Given another site has loaded the provider's sign-in link as an image 5 times
    And another site has loaded the sign-in callback as an image 6 times
    When the browser starts a sign-in from the login button
    Then the browser is sent to the provider

  Scenario: A new account past the appliance's user limit is refused with a page naming the limit
    Given the appliance allows 1 human user
    And "mallory" has signed in with OpenID Connect carrying the roles "gw-all"
    When "trent" signs in with OpenID Connect carrying the roles "gw-all"
    Then the response status is 403
    And the sign-in page says "Appliance limit reached for 'users'"
    And the dashboard is handed no session
    And human user "trent" is not stored

  Scenario: A deleted user is refused at their next OpenID Connect sign-in and not created again
    Given "trent" has signed in with OpenID Connect carrying the roles "gw-admins"
    And "mallory" has signed in with OpenID Connect carrying the roles "gw-power"
    And "trent" has deleted human user "mallory"
    When "mallory" signs in with OpenID Connect carrying the roles "gw-power"
    Then the response status is 403
    And the dashboard is handed no session
    And the OpenID Connect account "mallory" has one stored human user, who is "disabled"

  Scenario: Deleting a user who signs in with OpenID Connect answers that the record was kept disabled
    Given "trent" has signed in with OpenID Connect carrying the roles "gw-admins"
    And "mallory" has signed in with OpenID Connect carrying the roles "gw-all"
    When "trent" deletes human user "mallory"
    Then the response status is 200
    And the delete answers the outcome "disabled"

  Scenario: A deleted user restored by an administrator signs in as the same user with the role the provider maps
    Given "trent" has signed in with OpenID Connect carrying the roles "gw-admins"
    And "mallory" has signed in with OpenID Connect carrying the roles "gw-all"
    And "trent" has deleted human user "mallory"
    And "trent" has restored human user "mallory"
    When "mallory" signs in with OpenID Connect carrying the roles "gw-power"
    Then the response status is 200
    And the session "mallory" was handed signs them in with the role "poweruser"
    And the OpenID Connect account "mallory" has one stored human user, who is "approved"

  Scenario: Approving a deleted user without restoring them is refused as deleted
    Given "trent" has signed in with OpenID Connect carrying the roles "gw-admins"
    And "mallory" has signed in with OpenID Connect carrying the roles "gw-all"
    And "trent" has deleted human user "mallory"
    When "trent" approves human user "mallory" without restoring them
    Then the response status is 409
    And the user update is refused as "user_deleted"
    And the OpenID Connect account "mallory" has one stored human user, who is "disabled"

  Scenario: A deleted user stays refused at sign-in after an approval that did not restore them
    Given "trent" has signed in with OpenID Connect carrying the roles "gw-admins"
    And "mallory" has signed in with OpenID Connect carrying the roles "gw-all"
    And "trent" has deleted human user "mallory"
    And "trent" has approved human user "mallory" without restoring them
    When "mallory" signs in with OpenID Connect carrying the roles "gw-all"
    Then the response status is 403
    And the dashboard is handed no session

  Scenario: A deleted user restored after an approval that did not restore them signs in again
    Given "trent" has signed in with OpenID Connect carrying the roles "gw-admins"
    And "mallory" has signed in with OpenID Connect carrying the roles "gw-all"
    And "trent" has deleted human user "mallory"
    And "trent" has approved human user "mallory" without restoring them
    And "trent" has restored human user "mallory"
    When "mallory" signs in with OpenID Connect carrying the roles "gw-all"
    Then the response status is 200
    And the dashboard is handed a session

  Scenario: An OIDC sign-in raises a sign-in event that names its method
    Given an integration whose event set holds the sign-in events
    When "mallory" signs in with OpenID Connect carrying the roles "gw-all"
    Then the response status is 200
    And the integration receives a "user.login" event with login method "oidc"

  Scenario: An OIDC sign-in refused for its role raises a failed sign-in that names no user
    Given an integration whose event set holds the sign-in events
    When "mallory" signs in with OpenID Connect carrying the roles "contractors"
    Then the response status is 403
    And the integration receives a "user.login_failed" event with login method "oidc" and failure reason "role_not_mapped"
    And that event does not contain "mallory"

  Scenario: An OIDC sign-in outside the tenant binding raises a failed sign-in that names no user
    Given an integration whose event set holds the sign-in events
    When "mallory" signs in with OpenID Connect from the organisation "org-other" carrying the roles "gw-admins"
    Then the response status is 403
    And the integration receives a "user.login_failed" event with login method "oidc" and failure reason "claim_not_allowed"
    And that event does not contain "mallory"

  Scenario: A deleted user's OIDC sign-in raises a failed sign-in that names their kept record
    Given an integration whose event set holds the sign-in events
    And "trent" has signed in with OpenID Connect carrying the roles "gw-admins"
    And "mallory" has signed in with OpenID Connect carrying the roles "gw-power"
    And "trent" has deleted human user "mallory"
    When "mallory" signs in with OpenID Connect carrying the roles "gw-power"
    Then the response status is 403
    And the integration receives a "user.login_failed" event with login method "oidc" and failure reason "not_approved"
    And that event names the stored human user of the OpenID Connect account "mallory"

  Scenario: An OIDC sign-in whose code the provider refuses raises a failed sign-in that names no user
    Given an integration whose event set holds the sign-in events
    When "mallory" returns from the provider with a code it did not issue
    Then the response status is 401
    And the dashboard is handed no session
    And the integration receives a "user.login_failed" event with login method "oidc" and failure reason "oidc_rejected"
    And that event carries only the fields of a sign-in event for no account
    And that event does not contain "mallory"

  Scenario: An oidc.json that writes the client secret into the file stops the gateway at startup
    Given oidc.json sets "client_secret" to "string://bdd-secret-in-the-file"
    When the gateway tries to start
    Then the gateway refuses to start, naming "client_secret"
    And the gateway log does not contain "bdd-secret-in-the-file"

  Scenario: An oidc.json with a misspelt setting stops the gateway at startup
    Given oidc.json sets "required_claimz" to true
    When the gateway tries to start
    Then the gateway refuses to start, naming "unknown field `required_claimz`"

  Scenario: An oidc.json with no tenant binding stops the gateway at startup
    Given oidc.json has no tenant binding
    When the gateway tries to start
    Then the gateway refuses to start, naming "allow_any_account"

  Scenario: An oidc.json that opts out of the tenant binding and maps every account to a role with a pattern stops the gateway at startup
    Given oidc.json opts out of the tenant binding and maps the role pattern "regex:.+" to "administrator"
    When the gateway tries to start
    Then the gateway refuses to start, naming "role_mapping.values pattern regex:.+ matches values of other tenants"
