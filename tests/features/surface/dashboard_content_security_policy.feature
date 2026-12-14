Feature: Dashboard pages load only from the gateway
  The dashboard's pages are served with a Content-Security-Policy that lets them load scripts,
  styles, fonts and images only from the gateway itself, and with a Cross-Origin-Opener-Policy
  that keeps other sites' windows out of theirs. A browser reports what the policy blocks to the
  Admin API, which logs it without asking for a session.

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

  Scenario: Each violation in a browser's Reporting API batch is logged
    When a browser delivers a report of another type, then violations blocking "https://one.example/a.js" and "https://two.example/b.js", in one Reporting API batch
    Then the report is answered with 204
    And the gateway log has a warning containing "https://one.example/a.js"
    And the gateway log has a warning containing "https://two.example/b.js"

  Scenario: A report body over 16 KiB is answered like any other report
    When a caller sends a report body of 17 KiB
    Then the report is answered with 204
