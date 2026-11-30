Feature: SAML sign-in start
  In SAML mode the sign-in address answers only as a page the browser opens: another site that
  loads it as an image is refused with a readable page and spends none of the sign-in budget that
  saml.json's login_throttle gives each IP address, which still limits the pages the browser opens.

  Background:
    Given human users sign in with SAML
    And saml.json allows 1 sign-in start a minute from each IP address

  Scenario: Another site that loads the SAML sign-in address as an image is refused
    When another site loads the SAML sign-in address as an image
    Then the response status is 400
    And the sign-in page says "Open the sign-in page to sign in."
    And the browser is not redirected

  Scenario: Loading the SAML sign-in address as an image spends none of the sign-in budget
    Given another site has loaded the SAML sign-in address as an image 3 times
    And the browser has opened the SAML sign-in address and been sent to the identity provider
    When the browser opens the SAML sign-in address
    Then the response status is 429
