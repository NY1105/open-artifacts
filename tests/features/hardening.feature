Feature: Production hardening

  As the operator of a public instance
  I want size caps, write integrity and input checks to hold for hostile input
  So that one request cannot exhaust the Worker or break a published link

  Scenario: A streamed body without Content-Length is cut at the cap
    Given a request body sent as a stream with no Content-Length header
    When the body is larger than the request cap
    Then the answer is 413
    And the Worker stops reading shortly after the cap

  Scenario: A failed content write does not break the published link
    Given a published artifact at version 1
    When an update fails while storing the new version's content
    Then the artifact is still at version 1
    And its link still serves version 1
    And the next update succeeds as version 2

  Scenario: A JSON body that is not an object is a 400
    Given a JSON body of null, a number, a string or an array
    When it is sent to a route that expects a JSON object
    Then the answer is 400, never 500

  Scenario: Comment posts from visitors are rate limited
    Given the write rate limiter refuses the client address
    When a visitor posts a comment
    Then the answer is 429 and nothing is stored
    And the artifact's write token is not limited
