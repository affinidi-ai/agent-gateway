Feature: Compressed A2A answers an Access Point checks
  The gateway does not decompress. An Access Point that reads its Target's
  answer, for a response policy, asks the Target for an uncompressed one and
  refuses one compressed all the same, since its checks could not read it. An
  Access Point that reads nothing passes the caller's accepted encodings on.

  Background:
    Given an A2A surface targeting managed agent "bravo"

  Scenario: An Access Point with a response policy asks the Target for an uncompressed answer
    Given the surface has a response policy that allows every response
    And managed agent "bravo" compresses its replies with gzip when asked
    When the caller sends a request to the surface with header "accept-encoding" set to "gzip"
    Then the response status is 200
    And the response body matches managed agent "bravo" response
    And managed agent "bravo" received header "accept-encoding" with value "identity"

  Scenario: An Access Point with a response policy refuses an answer compressed all the same
    Given the surface has a response policy that allows every response
    And managed agent "bravo" compresses its replies with gzip even when not asked
    When the caller sends a request to the surface with header "accept-encoding" set to "gzip"
    Then the response status is 502
    And the response says the Target's answer is compressed
    And managed agent "bravo" received header "accept-encoding" with value "identity"

  Scenario: An Access Point with a response policy refuses an event stream compressed all the same
    Given the surface has a response policy that allows every response
    And managed agent "bravo" streams gzip-compressed events even when not asked
    When the caller sends a request to the surface with header "accept-encoding" set to "gzip"
    Then the response status is 502
    And the response says the Target's answer is compressed
    And managed agent "bravo" received header "accept-encoding" with value "identity"

  Scenario: An Access Point refuses a streamed answer compressed although it asked for an uncompressed one
    Given managed agent "bravo" streams gzip-compressed events even when not asked
    When the caller sends a streaming message to the surface
    Then the response status is 502
    And the response says the Target's answer is compressed
    And managed agent "bravo" received header "accept-encoding" with value "identity"

  Scenario: An Access Point that reads no answer passes the caller's accepted encodings on
    When the caller sends a request to the surface with header "accept-encoding" set to "gzip"
    Then the response status is 200
    And managed agent "bravo" received header "accept-encoding" with value "gzip"
