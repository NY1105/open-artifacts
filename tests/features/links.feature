Feature: Links inside an artifact
  As a viewer reading an artifact
  I want links in the page to open where I expect
  So that a click never leaves me with a blank frame or a page stacked inside a page

  Scenario: An external link without a target opens in a new tab
    Given an artifact with <a href="https://example.com/">
    When the viewer clicks the link
    Then a new tab opens on https://example.com/
    And the artifact frame stays on the artifact

  Scenario: A link to another artifact on this instance opens in the same tab
    Given an artifact with <a href="/a/<other id>">
    When the viewer clicks the link
    Then the browser tab goes to /a/<other id>
    And only one viewer header is shown

  Scenario: A new tab opened from an artifact is a normal page
    Given an artifact with <a href="https://example.com/" target="_blank">
    When the viewer clicks the link
    Then the new tab is not sandboxed (it can use its own storage)

  Scenario: Links in a password-protected artifact work after unlock
    Given an unlocked password-protected artifact with an external link
    When the viewer clicks the link
    Then a new tab opens on the link target

  Scenario: In-page anchors stay in the page
    Given an artifact with <a href="#section">
    When the viewer clicks the link
    Then the frame scrolls to #section and no tab opens

  Scenario: In-page anchors on a password page stay in the page
    Given a password page with <a href="#section">, unlocked
    When the viewer clicks the link
    Then the frame scrolls to #section and no viewer loads inside the frame

  Scenario: A trailing slash on an artifact URL redirects
    When I GET /a/:id/?v=1
    Then the response is a 301 redirect to /a/:id?v=1
