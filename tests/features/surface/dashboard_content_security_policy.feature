Feature: Dashboard pages load only from the gateway
  The dashboard's pages are served with a Content-Security-Policy that lets them load scripts,
  styles, fonts and images only from the gateway itself, and with a Cross-Origin-Opener-Policy
  that keeps other sites' windows out of theirs. A browser reports what the policy blocks to the
  Admin API as application/csp-report, which the gateway logs without asking for a session: at
  most 30 violations a minute, each URL without its query, from a body of at most 16 KiB.

  Background:
    Given an A2A surface targeting managed agent "bravo"
    And the gateway serves its dashboard
    And the gateway keeps its log of warnings

  Scenario: A dashboard page is served with its content security and opener policies
    When a browser opens "/settings/general"
    Then the dashboard page is served
    And the page allows scripts, styles, fonts and connections only from the gateway
    And the page reports what its Content-Security-Policy blocks to "/api/v1/csp-reports"
    And the page's Cross-Origin-Opener-Policy is "same-origin"

  Scenario: A browser reports a blocked script without a session
    When a browser reports that the Content-Security-Policy blocked "https://cdn.example/lib.js" under "script-src-elem"
    Then the report is answered with 204
    And the gateway log has a warning containing "Dashboard Content-Security-Policy violation"

  Scenario: A blocked URL is logged without its query
    When a browser reports that the Content-Security-Policy blocked "https://cdn.example/lib.js?token=secret-value" under "script-src-elem"
    Then the report is answered with 204
    And the gateway log has a warning containing "https://cdn.example/lib.js"
    And the gateway log has no warning containing "secret-value"

  Scenario: Reports over the minute's limit are not logged, and one notice says so
    When a browser reports 31 blocked scripts
    Then the report is answered with 204
    And the gateway log has exactly 30 warnings containing "Dashboard Content-Security-Policy violation"
    And the gateway log has exactly 1 warning containing "reports over the limit are not logged until the next minute"

  Scenario: A report sent as a type a page on another site can send is not logged
    When a page on another site reports that the Content-Security-Policy blocked "https://cdn.example/forged.js", as "text/plain"
    Then the report is answered with 204
    And the gateway log has no warning containing "https://cdn.example/forged.js"

  Scenario: A report body over 16 KiB is answered but not read
    When a browser reports that the Content-Security-Policy blocked "https://cdn.example/padded.js", padded to 17 KiB
    Then the report is answered with 204
    And the gateway log has no warning containing "https://cdn.example/padded.js"

  Scenario: A report body within 16 KiB is read
    When a browser reports that the Content-Security-Policy blocked "https://cdn.example/within.js", padded to 15 KiB
    Then the report is answered with 204
    And the gateway log has a warning containing "https://cdn.example/within.js"
