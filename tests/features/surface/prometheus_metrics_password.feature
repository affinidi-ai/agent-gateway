Feature: Prometheus metrics password
  An administrator can require HTTP Basic credentials to scrape the gateway's Prometheus
  metrics. The gateway stores the password only as a bcrypt hash and no settings answer carries
  that hash, including a signed-in user's own settings, which carry the system settings. A new
  password needs at least 12 characters and at most 71 bytes, the most bcrypt reads; a save that
  breaks either rule is refused and the stored password keeps working.

  Scenario: A user's own settings carry no metrics password hash
    Given operator "ada" has the "administrator" role
    And operator "ada" has turned on metrics authentication as "scraper" with password "scrape-password-1"
    And operator "bob" has the "user" role
    When operator "bob" reads their own settings
    Then the admin API response status is 200
    And the answer carries no metrics password hash

  Scenario: A metrics password shorter than 12 characters is refused and the stored one keeps working
    Given operator "ada" has the "administrator" role
    And operator "ada" has turned on metrics authentication as "scraper" with password "scrape-password-1"
    When operator "ada" sets the metrics password to "too-short"
    Then the admin API response status is 400
    And a metrics scrape as "scraper" with password "scrape-password-1" is answered with status 200
    And a metrics scrape as "scraper" with password "too-short" is answered with status 401
