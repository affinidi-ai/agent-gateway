Feature: The gateway signs in to a trust agent with an Ed25519 control key
  Every control key the gateway mints is Ed25519: the key of a connection the operator adds,
  whether it authenticates as a did:webvh the gateway publishes or as a did:key, and the key of
  its [vta] block. A connection create that names a control key algorithm is refused. A [vta]
  block that holds a stored ML-DSA-87 key still signs in with it until the key is rotated.

  Scenario: A new connection signs in with Ed25519
    Given the operator has connected a custom trust agent that reads the gateway's published DID
    When the operator verifies the custom connection
    Then the admin API response status is 200
    And the custom connection is connected
    And every Trust Task the trust agent received was signed with "eddsa-jcs-2022"

  Scenario: A new connection on a did:key signs in with Ed25519
    Given the operator has connected a custom trust agent as a did:key and paired it
    When the operator verifies the custom connection
    Then the admin API response status is 200
    And the custom connection is connected
    And every Trust Task the trust agent received was signed with "eddsa-jcs-2022"

  Scenario Outline: A connection create that names a control key algorithm is refused
    When the operator adds a custom trust agent connection that names control key algorithm "<algorithm>"
    Then the admin API response status is 400
    And the admin API error response mentions "control_key_algorithm"
    And the gateway has no trust agent connection named after the custom trust agent

    Examples:
      | algorithm |
      | mldsa87   |
      | ed25519   |

  Scenario: A gateway with a stored ML-DSA-87 control key still signs in with it
    Given a trust agent that knows the gateway by its published did:webvh
    And the gateway holds a stored ML-DSA-87 control key
    When a verifier reads the gateway's published token keys
    Then the gateway signed in to the trust agent with its stored ML-DSA-87 key
