Feature: An avatar is stored only as the image its bytes are
  An operator's avatar upload is judged by the bytes the file starts with, not by the type it
  is sent as. A PNG, JPEG, GIF or WebP image is stored, and served, as what it is. Anything
  else, SVG documents included, is refused and not stored.

  Background:
    Given the gateway serves its dashboard
    And operator "pete" has the "poweruser" role

  Scenario: An image sent under another type is stored and served as the image it is
    When operator "pete" uploads a PNG image as their avatar, sent as "image/gif"
    Then the admin API response status is 200
    And the avatar of operator "pete" is served as "image/png"

  Scenario: A browser does not take an avatar for another type or run it
    When operator "pete" uploads a PNG image as their avatar, sent as "image/png"
    Then the admin API response status is 200
    And a browser may not take the avatar of operator "pete" for another type or run it

  Scenario: An SVG document is not stored as an avatar
    When operator "pete" uploads an SVG document as their avatar, sent as "image/png"
    Then the admin API response status is 400
    And operator "pete" has no avatar they uploaded

  Scenario: An avatar over the size limit is refused and not stored
    When operator "pete" uploads a PNG image of 3 MiB as their avatar
    Then the admin API response status is 413
    And the admin API error response mentions "Avatar must be 2 MiB or smaller"
    And operator "pete" has no avatar they uploaded
