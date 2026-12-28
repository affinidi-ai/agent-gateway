Feature: SAML sign-in start and response
  In SAML mode the sign-in address, and the address the identity provider sends the browser to
  with its response, answer only as pages the browser opens: another site that loads the sign-in
  address as an image, or posts a response from a hidden frame, is refused with a readable page and
  spends none of the budget that saml.json's login_throttle gives each IP address. Sign-in starts
  and responses each get that budget, counted apart, and it still limits the pages the browser
  opens.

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

  Scenario: Another site that posts a SAML response from a hidden frame is refused
    When another site posts a SAML response to the gateway from a hidden frame
    Then the response status is 400
    And the sign-in page says "Open the sign-in page to sign in."

  Scenario: A SAML response posted from a hidden frame spends none of the response budget
    Given another site has posted a SAML response to the gateway from a hidden frame 3 times
    When a SAML response the identity provider did not sign is posted to the gateway
    Then the response status is 401

  Scenario: A SAML response past the response budget of an IP address is refused
    Given a SAML response the identity provider did not sign has been posted to the gateway
    When a SAML response the identity provider did not sign is posted to the gateway
    Then the response status is 429

  Scenario: Starting a SAML sign-in spends none of the response budget
    Given the browser has opened the SAML sign-in address and been sent to the identity provider
    When a SAML response the identity provider did not sign is posted to the gateway
    Then the response status is 401
