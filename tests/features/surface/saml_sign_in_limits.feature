Feature: SAML sign-in answers are bounded
  The endpoint that takes the identity provider's answer is open to anyone, so it reads only a
  limited form and a limited SAML response and refuses a larger one before parsing any of it.

  Background:
    Given human users sign in with SAML

  Scenario: A sign-in form larger than the gateway accepts is refused
    When a sign-in form larger than the gateway accepts is posted to the sign-in endpoint
    Then the response status is 413

  Scenario: A SAML response larger than the gateway reads is refused
    When a SAML response larger than the gateway reads is posted to the sign-in endpoint
    Then the response status is 401
    And the browser is not given a session
