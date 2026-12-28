Feature: Choosing where an A2A proxy sends its secret needs secrets.view
  An A2A proxy sends its Direct Line secret to its base URL with every request. Creating a
  proxy, or changing the secret it sends or its base URL, needs secrets.view as well as
  a2a_proxies.edit, so an operator who may not read a secret cannot send it to a host of
  their choice. Any other change to a proxy needs only a2a_proxies.edit. The base URL must be
  on a Direct Line service host.

  Background:
    Given the appliance holds the secret "direct-line-secret"
    And operator "pete" has the "poweruser" role

  Scenario: An operator who may not read secrets cannot create an A2A proxy
    When operator "pete" creates an A2A proxy that sends the secret "direct-line-secret"
    Then the admin API response status is 403
    And no A2A proxy is stored

  Scenario: An operator who may not read secrets edits an A2A proxy that keeps its secret and base URL
    Given the operator has created an A2A proxy "worker" that sends the secret "direct-line-secret"
    When operator "pete" changes the description of the A2A proxy "worker" and keeps its secret and base URL
    Then the admin API response status is 200
    And the A2A proxy "worker" has the description "changed"

  Scenario: An operator who may not read secrets cannot change where an A2A proxy sends its secret
    Given the operator has created an A2A proxy "worker" that sends the secret "direct-line-secret"
    When operator "pete" points the A2A proxy "worker" at "https://europe.directline.botframework.com/v3/directline"
    Then the admin API response status is 403
    And the A2A proxy "worker" sends its secret to "https://directline.botframework.com/v3/directline"

  Scenario: Pointing an A2A proxy at a host outside the Direct Line service is refused
    Given the operator has created an A2A proxy "worker" that sends the secret "direct-line-secret"
    When the operator points the A2A proxy "worker" at "https://example.com/v3/directline"
    Then the admin API response status is 400
    And the A2A proxy "worker" sends its secret to "https://directline.botframework.com/v3/directline"

  Scenario: An A2A proxy can send its secret to a regional Direct Line host
    Given the operator has created an A2A proxy "worker" that sends the secret "direct-line-secret"
    When the operator points the A2A proxy "worker" at "https://europe.directline.botframework.com/v3/directline"
    Then the admin API response status is 200
    And the A2A proxy "worker" sends its secret to "https://europe.directline.botframework.com/v3/directline"
