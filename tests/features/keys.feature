Feature: Access keys (always-on master keys by group)
  As the owner of this instance
  I want pages that open with a saved key instead of a link alone
  So that my team sees its pages without typing a password, and nobody else does

  Background:
    Given the owner key's SHA-256 is set as the Worker secret OWNER_KEY_SHA256
    And a viewer key for group "team" was registered by the owner (only its hash is stored)

  Scenario: Public pages work exactly as before
    Given a page published without visibility
    When anyone opens /a/:id without a key
    Then the page renders as today

  Scenario: A group page needs a key of its group
    Given a page published with visibility "org" and org "team"
    Then without a key /raw, /frame, /og and the metadata API answer 404
    And the "team" key opens it
    And the owner key opens it
    And a key of another group, a wrong key, or a revoked key does not

  Scenario: A private page opens only with the owner key
    Given a page published with visibility "private"
    Then only the owner key opens it

  Scenario: The viewer asks for a key without leaking the page
    Given a group page
    When a browser opens /a/:id without a key
    Then it gets an "Enter key" page with status 401
    And the page title, description and content are not in the HTML

  Scenario: A saved key opens the page without typing
    Given the "team" key is saved in this browser
    When the viewer opens a "team" page
    Then the page renders without any prompt

  Scenario: Removing a key stops it at once
    When the owner revokes the "team" key
    Then the next request with that key is refused

  Scenario: Keys never write
    Then PUT and DELETE on an artifact with any access key are refused

  Scenario: Password pages are not touched
    Given a password-protected page
    When the owner key is presented
    Then the page still asks for its password and the server still has only ciphertext

  Scenario: Wrong keys are rate limited
    When one address sends too many wrong keys
    Then it gets 429 until the window passes

  Scenario: The key is never echoed
    Then no response body, header, redirect or log line contains a key value
    And a key is only accepted from the X-OA-Key header, never from a URL or cookie

  Scenario: The owner manages keys from the CLI
    When the owner runs "artifact.mjs keys create --group team"
    Then a new key is made locally, only its hash is sent, and its value is written to a 0600 file or the clipboard, never to the terminal
