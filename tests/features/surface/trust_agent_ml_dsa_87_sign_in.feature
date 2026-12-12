Feature: The gateway signs in to a trust agent with an ML-DSA-87 control key
  A connection the operator adds authenticates as a did:webvh the gateway publishes. Its new
  control key is Ed25519 unless the operator asks for ML-DSA-87, since a trust agent that does
  not accept ML-DSA-87 would leave the connection unusable. With an ML-DSA-87 key the gateway
  signs in, and signs every Trust Task, with the mldsa87-jcs-2024 cryptosuite. A connection
  that authenticates as a did:key keeps an Ed25519 key, because an ML-DSA-87 did:key is too
  large to sign in as. A trust agent that refuses the ML-DSA-87 sign-in leaves the connection
  unusable: the gateway never signs in with Ed25519 instead.

  Scenario: Gateway logs in to the VTA with ML-DSA-87
    Given the operator has connected a custom trust agent with an ML-DSA-87 key that reads the gateway's published DID
    When the operator verifies the custom connection
    Then the admin API response status is 200
    And the custom connection is connected
    And every Trust Task the trust agent received was signed with "mldsa87-jcs-2024"

  Scenario: A connection that names no algorithm signs in with Ed25519
    Given the operator has connected a custom trust agent that reads the gateway's published DID
    When the operator verifies the custom connection
    Then the admin API response status is 200
    And the custom connection is connected
    And every Trust Task the trust agent received was signed with "eddsa-jcs-2022"

  Scenario: A gateway without a did:webvh identity stays on Ed25519
    Given the operator has connected a custom trust agent as a did:key and paired it
    When the operator verifies the custom connection
    Then the admin API response status is 200
    And the custom connection is connected
    And every Trust Task the trust agent received was signed with "eddsa-jcs-2022"

  Scenario: Fail closed against a VTA without ML-DSA-87
    Given the operator has added, with an ML-DSA-87 key, a custom trust agent without ML-DSA-87 that reads the gateway's published DID
    When the operator verifies the custom connection
    Then the admin API response status is 502
    And the custom connection is not connected and says the trust agent may not support ML-DSA-87
    And the trust agent received only ML-DSA-87 sign-ins from the gateway
