Feature: Where a caller authentication method reads its credential
  The gateway reads a caller's credential from an HTTP header or the client
  certificate, never from the request body. A save refuses a new Access Point
  method that reads MCP _meta or the A2A message extension. A surface stored
  with such a method keeps saving while the method is unchanged, so its other
  settings can still be edited, and the method can be moved to a header.

  Scenario Outline: A new method that reads its credential from the request body is refused
    Given the appliance holds the secret "caller-keys"
    And a surface draft for route "/example" whose Access Point checks callers by the API key in secret "caller-keys" read from <location>
    When the operator creates the surface from the draft
    Then the admin API response status is 400
    And the admin API error response mentions "where the gateway reads no caller credential"

    Examples:
      | location                    |
      | "MCP _meta"                 |
      | "the A2A message extension" |

  Scenario: A surface stored with such a method saves while the method is unchanged
    Given an A2A surface targeting managed agent "bravo"
    And the surface requires "API Key" source authentication read from "the A2A message extension"
    When the operator saves the surface with the description "edited"
    Then the admin API response status is 200

  Scenario: A change to such a method is refused while it still reads the request body
    Given an A2A surface targeting managed agent "bravo"
    And the surface requires "API Key" source authentication read from "the A2A message extension"
    And the appliance holds the secret "caller-keys"
    When the operator saves the surface with its API key method checking secret "caller-keys"
    Then the admin API response status is 400
    And the admin API error response mentions "where the gateway reads no caller credential"

  Scenario: Such a method can be moved to a header
    Given an A2A surface targeting managed agent "bravo"
    And the surface requires "API Key" source authentication read from "the A2A message extension"
    When the operator saves the surface reading the API key from header "X-API-Key"
    Then the admin API response status is 200
