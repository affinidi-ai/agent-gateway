Feature: Sign-in integration events
  A human user's sign-in raises the integration event `user.login`, and a sign-in that reaches
  credential verification and fails raises `user.login_failed`, as does a SAML response the
  gateway rejects. An integration whose event set holds them receives both. Both name the sign-in
  method; a failed one also names its reason, and names the user only when the account exists,
  as it is stored. Each sign-in raises one event, and completing a sign-in the gateway did not
  start raises none. The caller's answer to a failed sign-in is the same either way. Deleting a
  SAML user keeps a disabled record under their SAML user ID, so their next sign-in is refused as
  not approved and creates no user. The events match the reference events under
  tests/fixtures/integration_events.

  Background:
    Given an integration whose event set holds the sign-in events

  Scenario: A passkey sign-in with a passkey that is not the user's raises a failed sign-in
    Given human user "alpha" is approved
    And a passkey sign-in has been started for human user "alpha"
    When the sign-in is completed with a passkey that is not the user's
    Then the response status is 401
    And the integration receives a "user.login_failed" event with login method "passkey" and failure reason "invalid_credential"
    And that event carries only the fields of a sign-in event for an existing account
    And that event names human user "alpha"
    And that event matches the reference event "user.login_failed.existing_account"
    And the integration receives no other sign-in event

  Scenario: A passkey sign-in for an account awaiting approval raises a failed sign-in naming it
    Given human user "delta" has registered a passkey and awaits approval
    And a passkey sign-in has been started for human user "delta"
    When the sign-in is completed with the user's passkey
    Then the response status is 401
    And the integration receives a "user.login_failed" event with login method "passkey" and failure reason "not_approved"
    And that event carries only the fields of a sign-in event for an existing account
    And that event names human user "delta"
    And the integration receives no other sign-in event

  Scenario: A failed passkey sign-in for an unknown username names no user
    Given a passkey sign-in has been started for the unknown username "bravo"
    When the sign-in is completed with a passkey that is not the user's
    Then the response status is 401
    And the integration receives a "user.login_failed" event with login method "passkey" and failure reason "unknown_user"
    And that event carries only the fields of a sign-in event for no account
    And that event does not contain "bravo"
    And that event matches the reference event "user.login_failed.no_account"
    And the integration receives no other sign-in event

  Scenario: A successful passkey sign-in raises a sign-in that names its method
    Given human user "charlie" is approved and has a passkey
    And a passkey sign-in has been started for human user "charlie"
    When the sign-in is completed with the user's passkey
    Then the response status is 200
    And the integration receives a "user.login" event with login method "passkey"
    And that event carries only the fields of a sign-in event for an existing account
    And that event names no failure reason
    And that event names human user "charlie"
    And that event matches the reference event "user.login"
    And the integration receives no other sign-in event

  Scenario: A rejected SAML response raises a failed sign-in that names no user
    Given human users sign in with SAML
    When a SAML response the identity provider did not sign is posted to the gateway
    Then the response status is 401
    And the integration receives a "user.login_failed" event with login method "saml" and failure reason "saml_rejected"
    And that event carries only the fields of a sign-in event for no account
    And that event does not contain "member@example.test"
    And the integration receives no other sign-in event

  Scenario: A SAML response signed with a key it carries itself is refused and creates no user
    Given human users sign in with SAML
    And "alpha" has signed in with SAML as the first user and that event was received
    When "mallory" signs in with SAML carrying the identity provider roles "gw-admins" through a response signed with a key it carries itself
    Then the response status is 401
    And the gateway issues no session cookie
    And only the first human user is stored
    And the integration receives a "user.login_failed" event with login method "saml" and failure reason "saml_rejected"
    And the integration receives no other sign-in event besides the first user's

  Scenario: A SAML response signed with a certificate it carries itself is refused and creates no user
    Given human users sign in with SAML
    And "alpha" has signed in with SAML as the first user and that event was received
    When "mallory" signs in with SAML carrying the identity provider roles "gw-admins" through a response signed with a certificate it carries itself
    Then the response status is 401
    And the gateway issues no session cookie
    And only the first human user is stored
    And the integration receives a "user.login_failed" event with login method "saml" and failure reason "saml_rejected"
    And the integration receives no other sign-in event besides the first user's

  Scenario: A SAML response wrapping a signed error response around an unsigned assertion is refused
    Given human users sign in with SAML
    And "alpha" has signed in with SAML as the first user and that event was received
    When "mallory" signs in with SAML carrying the identity provider roles "gw-admins" through a response that wraps a signed error response around an unsigned assertion
    Then the response status is 401
    And the gateway issues no session cookie
    And only the first human user is stored
    And the integration receives a "user.login_failed" event with login method "saml" and failure reason "saml_rejected"
    And the integration receives no other sign-in event besides the first user's

  Scenario: A signed SAML response sent again around the request of another sign-in is refused
    Given human users sign in with SAML
    When "alpha" signs in with SAML and that signed response is sent again around the request of another sign-in
    Then the response status is 401
    And the gateway issues no session cookie
    And the integration receives a "user.login" event with login method "saml" for user "alpha"
    And the integration receives a "user.login_failed" event with login method "saml" and failure reason "saml_rejected"
    And the integration receives no other sign-in event besides the first user's

  Scenario: A SAML response that carries no signing certificate signs in
    Given human users sign in with SAML
    And "alpha" has signed in with SAML as the first user and that event was received
    When "mallory" signs in with SAML through a response that carries no signing certificate
    Then the response status is 200
    And the integration receives a "user.login" event with login method "saml" for user "mallory"
    And the integration receives no other sign-in event besides the first user's

  Scenario: A SAML sign-in whose role is mapped to a gateway role signs in with that role
    Given human users sign in with SAML
    And "alpha" has signed in with SAML as the first user and that event was received
    When "mallory" signs in with SAML carrying the identity provider roles "gw-admins"
    Then the response status is 200
    And the integration receives a "user.login" event with login method "saml" for user "mallory"
    And that event reports the user role "administrator"
    And the integration receives no other sign-in event besides the first user's

  Scenario: A SAML sign-in with several roles gets the highest mapped one whatever their order
    Given human users sign in with SAML
    And "alpha" has signed in with SAML as the first user and that event was received
    When "mallory" signs in with SAML carrying the identity provider roles "contractors,gw-all,gw-power"
    Then the response status is 200
    And the integration receives a "user.login" event with login method "saml" for user "mallory"
    And that event reports the user role "poweruser"
    And the integration receives no other sign-in event besides the first user's

  Scenario: A SAML sign-in whose role is in a second attribute statement gets the mapped role
    Given human users sign in with SAML
    And "alpha" has signed in with SAML as the first user and that event was received
    When "mallory" signs in with SAML carrying the identity provider roles "gw-admins" in a second attribute statement
    Then the response status is 200
    And the integration receives a "user.login" event with login method "saml" for user "mallory"
    And that event reports the user role "administrator"
    And the integration receives no other sign-in event besides the first user's

  Scenario: A SAML sign-in whose roles come as repeated attributes gets the highest mapped one
    Given human users sign in with SAML
    And "alpha" has signed in with SAML as the first user and that event was received
    When "mallory" signs in with SAML carrying the identity provider roles "gw-admins,contractors" as repeated attributes
    Then the response status is 200
    And the integration receives a "user.login" event with login method "saml" for user "mallory"
    And that event reports the user role "administrator"
    And the integration receives no other sign-in event besides the first user's

  Scenario: A SAML sign-in whose role is not mapped gets the default role
    Given human users sign in with SAML
    And saml.json sets "default_role" to "user"
    And "alpha" has signed in with SAML as the first user and that event was received
    When "mallory" signs in with SAML carrying the identity provider roles "contractors"
    Then the response status is 200
    And the integration receives a "user.login" event with login method "saml" for user "mallory"
    And that event reports the user role "user"
    And the integration receives no other sign-in event besides the first user's

  Scenario: A user who signed in with a mapped role is refused when the role is no longer mapped
    Given human users sign in with SAML
    And "alpha" has signed in with SAML as the first user and that event was received
    And "mallory" has signed in with SAML carrying the identity provider roles "gw-admins" and that event was received
    When "mallory" signs in with SAML carrying the identity provider roles "contractors"
    Then the response status is 403
    And the integration receives a "user.login_failed" event with login method "saml" and failure reason "role_not_mapped"
    And human user "mallory" keeps the stored role "administrator"

  Scenario: A deleted SAML user is refused at their next SAML sign-in and not created again
    Given human users sign in with SAML
    And "alpha" has signed in with SAML as the first user and that event was received
    And "mallory" has signed in with SAML carrying the identity provider roles "gw-all" and that event was received
    And "alpha" has deleted human user "mallory"
    When "mallory" signs in with SAML carrying the identity provider roles "gw-all"
    Then the response status is 403
    And the gateway issues no session cookie
    And the SAML account "mallory" has one stored human user, who is "disabled"
    And the integration receives a "user.login_failed" event with login method "saml" and failure reason "not_approved"

  Scenario: Deleting a user who signs in with SAML answers that the record was kept disabled
    Given human users sign in with SAML
    And "alpha" has signed in with SAML as the first user and that event was received
    And "mallory" has signed in with SAML carrying the identity provider roles "gw-all" and that event was received
    When "alpha" deletes human user "mallory"
    Then the response status is 200
    And the delete answers the outcome "disabled"

  Scenario: A SAML sign-in with two different user IDs as repeated attributes is refused and creates no user
    Given human users sign in with SAML
    And "alpha" has signed in with SAML as the first user and that event was received
    When "mallory" signs in with SAML carrying two different user IDs as repeated attributes
    Then the response status is 403
    And the gateway issues no session cookie
    And only the first human user is stored
    And the integration receives a "user.login_failed" event with login method "saml" and failure reason "ambiguous_attribute"
    And the integration receives no other sign-in event besides the first user's

  Scenario: A SAML sign-in reads the user ID from the first attribute statement only
    Given human users sign in with SAML
    And "alpha" has signed in with SAML as the first user and that event was received
    And "mallory" has signed in with SAML carrying the identity provider roles "gw-all" and that event was received
    When "mallory" signs in with SAML carrying two different user IDs in separate attribute statements
    Then the response status is 200
    And the integration receives a "user.login" event with login method "saml" for user "mallory"
    And human user "mallory" is stored once

  Scenario: A SAML sign-in with two different usernames as repeated attributes is refused and creates no user
    Given human users sign in with SAML
    And "alpha" has signed in with SAML as the first user and that event was received
    When "mallory" signs in with SAML carrying two different usernames as repeated attributes
    Then the response status is 403
    And the gateway issues no session cookie
    And only the first human user is stored
    And the integration receives a "user.login_failed" event with login method "saml" and failure reason "ambiguous_attribute"
    And the integration receives no other sign-in event besides the first user's

  Scenario: A SAML sign-in with two different email addresses signs in and keeps one account
    Given human users sign in with SAML
    And "alpha" has signed in with SAML as the first user and that event was received
    When "mallory" signs in with SAML carrying two different email addresses as repeated attributes
    Then the response status is 200
    And the integration receives a "user.login" event with login method "saml" for user "mallory"
    And human user "mallory" is stored once

  Scenario: A SAML sign-in whose user ID attribute is only in a second statement is found by its NameID
    Given human users sign in with SAML
    And "alpha" has signed in with SAML as the first user and that event was received
    And "mallory" has signed in with SAML carrying the identity provider roles "gw-all" and that event was received
    When "mallory" signs in with SAML carrying the user ID only in a second attribute statement
    Then the response status is 200
    And the integration receives a "user.login" event with login method "saml" for user "mallory"
    And human user "mallory" is stored once

  Scenario: A SAML sign-in whose role is named like a gateway role but not mapped is refused
    Given human users sign in with SAML
    And "alpha" has signed in with SAML as the first user and that event was received
    When "mallory" signs in with SAML carrying the identity provider roles "admin"
    Then the response status is 403
    And the integration receives a "user.login_failed" event with login method "saml" and failure reason "role_not_mapped"
    And that event carries only the fields of a sign-in event for no account
    And that event does not contain "mallory"
    And that event matches the reference event "user.login_failed.role_not_mapped"
    And the integration receives no other sign-in event besides the first user's

  Scenario: A SAML sign-in with no role is refused
    Given human users sign in with SAML
    And "alpha" has signed in with SAML as the first user and that event was received
    When "mallory" signs in with SAML carrying the identity provider roles ""
    Then the response status is 403
    And the integration receives a "user.login_failed" event with login method "saml" and failure reason "role_not_mapped"
    And the integration receives no other sign-in event besides the first user's

  Scenario: Completing a passkey sign-in the gateway did not start raises nothing
    When a passkey sign-in is completed without a sign-in the gateway started
    Then the response status is 400
    And the integration receives no sign-in event

  Scenario: An integration with Agent Watch's template receives the event data as its record
    Given another integration uses Agent Watch's template
    And human user "alpha" is approved
    And a passkey sign-in has been started for human user "alpha"
    When the sign-in is completed with a passkey that is not the user's
    Then the response status is 401
    And that integration receives the "user.login_failed" event as a record with login method "passkey" and failure reason "invalid_credential"
    And that record matches the reference event "user.login_failed.existing_account"
