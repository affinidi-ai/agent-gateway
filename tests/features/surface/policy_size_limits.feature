Feature: Rego policies the gateway cannot compile safely are refused
  A policy that is too large, nested too deeply, or chains too many operators in one expression
  could overflow the Rego parser's stack and abort the gateway, so the management API refuses it
  when it is saved or tested, and says which limit it broke. An ordinary policy is accepted.

  Background:
    Given A2A surface "alpha" exists for route "/example" with managed agent "bravo" as its target

  Scenario: An ordinary policy is saved
    When the operator creates a surface policy definition with "an ordinary rule"
    Then the admin API response status is 201

  Scenario Outline: A policy that could abort the gateway is refused when it is saved
    When the operator creates a surface policy definition with "<shape>"
    Then the admin API response status is 400
    And the admin API error response mentions "<limit>"

    Examples:
      | shape                                        | limit                    |
      | larger than 128 KiB                          | too large                |
      | nested 200 brackets deep                     | nested too deeply        |
      | chaining 600 operators in one expression     | too many operators       |
      | chaining 600 field accesses in one expression | too many operators      |

  Scenario Outline: A draft policy that could abort the gateway is refused when it is tested
    Given the operator has created a surface policy definition with "an ordinary rule"
    When the operator tests a draft policy with "<shape>"
    Then the admin API response status is 400
    And the admin API error response mentions "<limit>"

    Examples:
      | shape                                    | limit              |
      | larger than 128 KiB                      | too large          |
      | nested 200 brackets deep                 | nested too deeply  |
      | chaining 600 operators in one expression | too many operators |

  Scenario: The gateway keeps serving after a refused policy
    Given the operator has created a surface policy definition with "an ordinary rule"
    And the operator has tried to create a surface policy definition with "chaining 600 operators in one expression"
    When the caller sends a request to the surface path "/example/foo"
    Then the response status is 200
