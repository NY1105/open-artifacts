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

  Scenario: The owner key opens password pages
    Given a password page published from a machine that holds the owner key
    When a browser with the saved owner key opens it
    Then it opens without the password, decrypted in the browser
    And a viewer key, or no key, still gets the password box
    And the server still holds only ciphertext (the envelope and ownerWrap)

  Scenario: Old password pages get the owner's copy once
    When the owner runs "artifact.mjs keys wrap-passwords --credentials <file> --apply"
    Then each page whose saved password decrypts it gets an ownerWrap
    And the owner's copy of that password, for the directory
    And with several files, the saved password that opens the page is used
    And the output holds only page ids and counts, never a password or key
    And without --apply nothing is written

  Scenario: One key record for every key
    Then every key is a record with a hash, role, scope, label, created, expires and revoked
    And the roles are "owner" and "viewer"; "admin" and "editor" are refused for now
    And a viewer key's scope is all pages, a list of groups, or a list of page ids
    And an expired or revoked key gets 401
    And keys made before this change keep working as group keys

  Scenario: The owner secret until an owner record exists
    Given OWNER_KEY_SHA256 is set and no owner record exists
    Then the secret's key is the owner
    When the owner runs "artifact.mjs keys owner-migrate"
    Then the same key keeps working from its record
    And the secret alone is refused from then on

  Scenario: Wrong keys are rate limited
    When one address sends too many wrong keys
    Then it gets 429 until the window passes

  Scenario: The key is never echoed
    Then no response body, header, redirect or log line contains a key value
    And a key is only accepted from the X-OA-Key header, never from a URL or cookie

  Scenario: The owner manages keys from the CLI
    When the owner runs "artifact.mjs keys create --group team"
    Then a new key is made locally, only its hash is sent, and its value is written to a 0600 file or the clipboard, never to the terminal
