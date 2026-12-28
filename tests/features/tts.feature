Feature: Read-aloud audio
  A published page asks for spoken audio with oa.tts.fetchAudio(text). The
  viewer's host page calls POST /api/artifacts/:id/tts; the ElevenLabs key
  never leaves the server and the page keeps its sandbox.

  Scenario: Off unless the deploy configures it
    Given a deploy without ELEVENLABS_API_KEY or without TTS_LIMITER
    When anyone calls POST /api/artifacts/:id/tts
    Then the answer is 503

  Scenario: Only viewers of the page get audio
    Then an unknown page id is refused with 404
    And a password page is refused with 403
    And an "org" page is refused with 403 without a key that may view it
    And a request from another site is refused with 403

  Scenario: Input limits
    Then missing, empty or non-string text is refused with 400
    And text over 8000 characters is refused with 400
    And a body that is not application/json is refused with 415
    And a body over 64 KiB is refused with 413

  Scenario: The first request for a text calls ElevenLabs
    Given a text nobody asked for before
    When a viewer requests it
    Then ElevenLabs is called once with model eleven_v4_turbo and voice QtY3JBOUKEB5xzrRfOKc
    And the answer is 200 audio/mpeg with X-TTS-Cache: MISS
    And the audio is stored in R2 under tts/v1/<model>/<voice>/<sha256 of the text>.mp3

  Scenario: A replay costs nothing
    Given a text that was requested before
    When any viewer requests it again
    Then the answer is 200 audio/mpeg with X-TTS-Cache: HIT
    And ElevenLabs is not called

  Scenario: Uncached requests are rate-limited
    Given a client over 30 uncached requests in 60 s on one page
    Then the next uncached request is refused with 429
    And a cached text still plays

  Scenario: A failed ElevenLabs call is not cached
    When ElevenLabs answers with an error or an empty body
    Then the answer is 502
    And the next request calls ElevenLabs again

  Scenario: The page reaches audio through the host only
    Then the frame defines oa.tts before the page's own scripts and never fetches
    And the host answers only its own frame and builds the URL from its own page id
    And the audio crosses to the frame as a transferred ArrayBuffer and resolves as an audio/mpeg Blob
    And a failed request rejects with the server's status and error
    And an aborted request rejects with AbortError and its late answer is ignored
    And neither the frame CSP nor the host CSP changes
