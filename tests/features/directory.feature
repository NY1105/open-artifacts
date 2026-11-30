Feature: Directory of artifacts
  As a key holder
  I want one page that lists the artifacts my key opens
  So that I can find a page without keeping every link

  Scenario: Without a key the directory is empty
    When anyone opens /a/ without a saved key
    Then the page shows only an "Enter key" box
    And no artifact title, id or link is in the HTML

  Scenario: With a saved key the key box never shows while the check runs
    Given a key is saved in this browser
    When the viewer opens /a/
    Then the first paint shows a "Loading pages" state, not the key box
    And the list replaces it when the key is accepted
    And the key box shows only if the saved key is refused or the server is unreachable

  Scenario: The list comes only from the API, with a key
    When GET /api/artifacts is called without a key or with a wrong key
    Then it answers 401

  Scenario: A group key lists its group's pages only
    Given pages in groups "team" and "other", a private page and public pages
    When the "team" key calls GET /api/artifacts
    Then only the "team" pages are listed

  Scenario: The owner key lists everything
    When the owner key calls GET /api/artifacts
    Then every page is listed with title, description, last update, protected flag, group and link

  Scenario: Search and filter
    Given the owner's list
    When the viewer types in the search box or picks a group or protection filter
    Then only matching rows stay visible

  Scenario: Routes follow resources
    When anyone opens / or /a
    Then they are sent to the list at /a/ (302 and 308), with no key in the address
    And the doc page is at /docs
    And /directory and /api/directory answer 404
    And every existing /a/{id} link still opens
