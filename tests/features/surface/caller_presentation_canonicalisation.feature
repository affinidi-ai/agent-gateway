Feature: Caller presentation canonicalisation
  Before it canonicalises a caller's presentation in an RDF-canonicalised proof format, the
  gateway runs the same canonicalisation on each graph it canonicalises, counting its steps: the
  presentation without its proofs, each proof on its own, and each credential it carries. The
  refused presentations below carry blank nodes added after they were signed, so what shows the
  bound is that the refusal comes at once.
  Canonicalisation has to try every ordering of blank nodes it cannot tell apart, so a
  presentation that would take more steps than the gateway allows is refused at once, like a bad
  signature, and the request carries no caller identity. A presentation that names a blank node
  like a label canonicalisation issues is refused the same way. A statement in the proof does not tell
  apart blank nodes outside it, since the two are canonicalised apart.
  The statements a presentation turns into are measured before they are built, so one whose
  statements would take more memory than the gateway allows, or nest deeper, is refused at once too.

  Background:
    Given an A2A surface targeting managed agent "bravo"
    And the surface has managed identity enabled
    And managed agent "bravo" response contains the agent-identity extension
    And the surface has a request policy that requires a verified caller identity
    And the caller's DID document lists its key for assertions and authentication

  Scenario: A presentation with a few blank nodes that cannot be told apart gives a verified caller identity
    When the caller sends a request with a presentation signed over 4 blank nodes that cannot be told apart, of a credential it issued itself
    Then the response status is 200
    And managed agent "bravo" received the forwarded request
    And the gateway answered the presentation within 2 seconds

  Scenario: A presentation with more blank nodes that cannot be told apart than the gateway accepts is refused at once
    When the caller sends a request with a presentation carrying 8 unsigned blank nodes that cannot be told apart, of a credential it issued itself
    Then the response status is 403
    And managed agent "bravo" was not called
    And the gateway answered the presentation within 2 seconds

  Scenario: Blank nodes that only the presentation's proof tells apart are refused at once
    When the caller sends a request with a presentation carrying 8 unsigned blank nodes that only its proof tells apart, of a credential it issued itself
    Then the response status is 403
    And managed agent "bravo" was not called
    And the gateway answered the presentation within 2 seconds

  Scenario: A presentation that names a blank node like a canonical label is refused
    When the caller sends a request with a presentation signed over a blank node named like a canonical label, of a credential it issued itself
    Then the response status is 403
    And managed agent "bravo" was not called

  Scenario: A presentation whose statements would take more memory than the gateway allows is refused at once
    When the caller sends a request with a presentation carrying 1500 unsigned statements about a node with a 64 KiB IRI, of a credential it issued itself
    Then the response status is 403
    And managed agent "bravo" was not called
    And the gateway answered the presentation within 2 seconds

  Scenario: A presentation whose statements nest deeper than the gateway allows is refused at once
    When the caller sends a request with a presentation carrying an unsigned list of 1500 entries, of a credential it issued itself
    Then the response status is 403
    And managed agent "bravo" was not called
    And the gateway answered the presentation within 2 seconds

  Scenario: A presentation that names a JSON-LD context the gateway does not carry is refused at once
    When the caller sends a request with a presentation carrying 1333 unsigned nodes that each name the context "https://w3id.org/traceability/v1", of a credential it issued itself
    Then the response status is 403
    And managed agent "bravo" was not called
    And the gateway answered the presentation within 2 seconds

  Scenario: A presentation that names more JSON-LD contexts than the gateway expands is refused at once
    When the caller sends a request with a presentation carrying 1500 unsigned nodes that each name the context "https://www.w3.org/ns/credentials/v2", of a credential it issued itself
    Then the response status is 403
    And managed agent "bravo" was not called
    And the gateway answered the presentation within 2 seconds

  Scenario: A presentation whose values nest deeper than the gateway expands gives no caller identity
    When the caller sends a request with a presentation signed over a value nested in 20 JSON-LD sets, of a credential it issued itself
    Then the response status is 403
    And managed agent "bravo" was not called

  Scenario: A presentation that holds more values than the gateway expands gives no caller identity
    When the caller sends a request with a presentation signed over 2500 empty JSON-LD nodes, of a credential it issued itself
    Then the response status is 403
    And managed agent "bravo" was not called

  Scenario Outline: The credentials of a presentation in a JCS format share one limit on the values they hold
    When the caller sends a request with a presentation in a JCS format of <count> credentials it issued itself in an RDF-canonicalised one, each holding 700 values
    Then the response status is <status>
    And managed agent "bravo" <reached>

    Examples:
      | count | status | reached                        |
      | 2     | 200    | received the forwarded request |
      | 4     | 403    | was not called                 |

  Scenario: A presentation with a number the gateway's libraries fail on gives no caller identity
    When the caller sends a request with a presentation carrying the unsigned number 1e3, of a credential it issued itself
    Then the response status is 403
    And managed agent "bravo" was not called

  Scenario: A presentation whose proof names its key with a query gives no caller identity
    When the caller sends a request with a presentation whose proof names its key with the query "service=a&service=b", of a credential it issued itself
    Then the response status is 403
    And managed agent "bravo" was not called

  Scenario: A presentation of a credential with a StatusList2021 entry gives a verified caller identity
    When the caller sends a request with a presentation of a credential it issued itself with a StatusList2021 entry
    Then the response status is 200
    And managed agent "bravo" received the forwarded request

  Scenario Outline: A proof in a format whose work the gateway does not measure is refused at once
    When the caller sends a request with a presentation whose <document> has an EIP-712 proof declaring a type of 4000 nested arrays
    Then the response status is 403
    And managed agent "bravo" was not called
    And the gateway answered the presentation within 2 seconds

    Examples:
      | document     |
      | presentation |
      | credential   |
