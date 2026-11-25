Feature: Directory of artifacts
  As a key holder
  I want one page that lists the artifacts my key opens
  So that I can find a page without keeping every link

  Scenario: Without a key the directory is empty
    When anyone opens /directory without a saved key
    Then the page shows only an "Enter key" box
    And no artifact title, id or link is in the HTML

  Scenario: The list comes only from the API, with a key
    When /api/directory is called without a key or with a wrong key
    Then it answers 401

  Scenario: A group key lists its group's pages only
    Given pages in groups "team" and "other", a private page and public pages
    When the "team" key calls /api/directory
    Then only the "team" pages are listed

  Scenario: The owner key lists everything
    When the owner key calls /api/directory
    Then every page is listed with title, description, last update, protected flag, group and link

  Scenario: Search and filter
    Given the owner's list
    When the viewer types in the search box or picks a group or protection filter
    Then only matching rows stay visible
