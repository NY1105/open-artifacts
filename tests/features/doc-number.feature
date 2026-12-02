Feature: Doc numbers
  As a reader or owner
  I want every page to carry a short, stable number
  So that I can name and find a page without its long id

  Scenario: Existing pages are numbered oldest first
    Given pages published before doc numbers existed
    When the schema upgrade runs
    Then every page gets a number, 1 for the oldest, in created order

  Scenario: A new page gets the next number, and a number is never reused
    Given the newest page has number N
    When that page is deleted and a new page is published
    Then the new page gets N + 1, not N

  Scenario: The number shows in the navbar
    When anyone opens /a/{id}
    Then the navbar title reads "#N · Title"

  Scenario: The directory shows, sorts and searches by number
    When the owner opens the directory
    Then each row shows "#N" before its title
    And the rows can be sorted by number
    And searching "#N" shows only that page

  Scenario: Old links keep working
    When anyone opens an existing /a/{id} link
    Then the page opens as before; the number is display and lookup only
