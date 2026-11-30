Feature: Server-stored page state
  A published page keeps shared JSON docs on the server (oa.db), so a
  checklist tick or a form answer survives a reload and other viewers see it.

  Scenario: State is off unless the page opts in
    Given a page published without "state"
    When anyone calls GET /api/artifacts/:id/state
    Then the answer is 404

  Scenario: Owner-only state
    Given a public page published with state "owner"
    When a visitor without a token writes a doc
    Then the answer is 403
    And the visitor can still read every doc
    When the page's write token writes a doc
    Then the doc is stored at version 1

  Scenario: Key writers
    Given a public page published with state "keys"
    Then a viewer key whose scope covers the page may write
    And a visitor without a key may only read

  Scenario: Public writers
    Given a public page published with state "public"
    Then a visitor without a key may write

  Scenario: Gated pages keep their gate
    Given an "org" page with state "public"
    Then a visitor without a key gets 404 for reads and writes

  Scenario: Versioned writes
    Given a doc at version 2
    When a write sends ifVersion 1
    Then the answer is 409 with the current doc
    When a write sends ifVersion 0 for a key that exists
    Then the answer is 409
    When a write sends ifVersion 2
    Then the doc is stored at version 3

  Scenario: Limits
    Then a key outside 1-128 of A-Z a-z 0-9 . _ : - is refused with 400
    And a value over 64 KiB is refused with 413
    And a page holds at most 500 docs; the next new key is refused with 413

  Scenario: State lives across versions and dies with the page
    Given a page with state docs
    When the page is republished without "state"
    Then the docs and the state mode stay
    When the page is deleted
    Then its docs are deleted too

  Scenario: No state on password pages
    When a password page is published with state "public"
    Then the publish is refused with 400

  Scenario: Polling for changes
    Given a viewer that polls with since "~"
    Then every doc comes back with key and version only, and a cursor
    When another viewer writes a doc
    And the viewer polls with that cursor
    Then the changed doc comes back with its value

  Scenario: The page reaches state through the host only
    Given the artifact frame (connect-src 'none')
    Then oa.db posts "oa:db" messages to its parent
    And the host page answers only messages from its own frame
    And the host builds every request URL from its own page id
