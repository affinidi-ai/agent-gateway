Feature: Credentials a trust agent context signs with ML-DSA-87
  A trust agent context that signs as a did:webvh listing an ML-DSA-87 key signs the
  credentials the gateway issues through it with the mldsa87-jcs-2024 cryptosuite, through
  keys/sign-document 0.3, whatever the connection's control key, and finds the key through
  keys/list 0.4, the first version that lists it. The gateway
  checks each one against that key before it hands it on: a credential the key does not
  verify never reaches the Target, and the request is refused rather than sent without it.

  Scenario: Gateway gets an ML-DSA-87 credential from the VTA
    Given MCP surface "alpha" targets MCP server "bravo"
    And the surface has an explicit inbound identity slot for MCP
    And MCP server "bravo" supports tool invocation
    And the operator has connected, with control_key_algorithm "mldsa87", a trust agent whose context "orders" signs as a did:webvh with an ML-DSA-87 key
    And the surface signs through that trust agent
    When the caller invokes MCP tool "get_news" with a valid inbound identity payload
    Then the response status is 200
    And MCP server "bravo" received a presentation whose credential the trust agent context issued
    And the credential MCP server "bravo" received carries an "mldsa87-jcs-2024" proof

  Scenario: The gateway finds an ML-DSA-87 context key through keys/list 0.4, the first version listing it
    Given MCP surface "alpha" targets MCP server "bravo"
    And the surface has an explicit inbound identity slot for MCP
    And MCP server "bravo" supports tool invocation
    And the operator has connected, with control_key_algorithm "mldsa87", a trust agent whose context "orders" signs as a did:webvh with an ML-DSA-87 key
    And the surface signs through that trust agent
    When the caller invokes MCP tool "get_news" with a valid inbound identity payload
    Then the response status is 200
    And the credential MCP server "bravo" received carries an "mldsa87-jcs-2024" proof
    And the trust agent read keys only through Trust Task "keys/list/0.4"

  Scenario: An ML-DSA-87 context signs ML-DSA-87 credentials behind an Ed25519 control key
    Given MCP surface "alpha" targets MCP server "bravo"
    And the surface has an explicit inbound identity slot for MCP
    And MCP server "bravo" supports tool invocation
    And the operator has connected, with control_key_algorithm "ed25519", a trust agent whose context "orders" signs as a did:webvh with an ML-DSA-87 key
    And the surface signs through that trust agent
    When the caller invokes MCP tool "get_news" with a valid inbound identity payload
    Then the response status is 200
    And the credential MCP server "bravo" received carries an "mldsa87-jcs-2024" proof

  Scenario: A credential with a forged ML-DSA-87 proof is refused, and the request is not sent without it
    Given MCP surface "alpha" targets MCP server "bravo"
    And the VP Audit Log keeps every audit event
    And the surface has an explicit inbound identity slot for MCP
    And MCP server "bravo" supports tool invocation
    And the operator has connected, with control_key_algorithm "mldsa87", a trust agent whose context "orders" signs as a did:webvh with an ML-DSA-87 key
    And the surface signs through that trust agent
    And the trust agent signs that context's documents with a key other than the context's
    When the caller invokes MCP tool "get_news" with a valid inbound identity payload
    Then the response status is 500
    And MCP server "bravo" was not called
    And the VP Audit Log records a request refusal for "a request whose identity presentation could not be signed"
