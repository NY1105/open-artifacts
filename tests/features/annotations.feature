Feature: Whole-document drawing strokes, double-right-click quote comments, and clipboard support

  Scenario: Create, read, edit, and delete drawing strokes and quote comments
    Given a published public HTML artifact
    When a viewer posts a freehand stroke and a quote comment to /api/artifacts/:id/annotations
    Then GET /api/artifacts/:id/annotations returns both the stroke and comment with a non-empty drawingSvg
    And PATCH /api/artifacts/:id/annotations/:annId updates the comment text with its deleteToken or owner token
    And DELETE /api/artifacts/:id/annotations/:annId removes an item only with its deleteToken or owner token

  Scenario: Enforce auth on key-gated and password-protected artifacts
    Given a key-gated private artifact and a password-protected encrypted artifact
    When an unauthenticated caller accesses /api/artifacts/:id/annotations
    Then the key-gated artifact returns 404 without a valid key or write token
    And the password-protected artifact returns 403 without owner or write-token authorization
    And an owner with X-OA-Key or writeToken can read and manage annotations

  Scenario: Skip the annotations read a signed-out visitor cannot make
    Given a password-protected artifact and a visitor with no key, write token, or manage session
    When the page loads and is unlocked with the password
    Then the host sends no annotations request and the console logs no 403
    And visitors with a key, write token, or manage session still load annotations

  Scenario: Enforce payload validation and size limits
    Given a published public HTML artifact
    When a caller sends malformed colors, empty comment text, out-of-range coordinates, or oversized payloads
    Then the server rejects them with 400 or 413

  Scenario: Allow clipboard writes inside the sandboxed artifact iframe
    Given a viewer host shell, unlock shell, or key shell
    Then the artifact iframe includes allow="clipboard-write" without adding allow-same-origin

  Scenario: Read annotations from the CLI without leaking secrets
    Given an artifact with saved comments and drawing strokes
    When an agent runs artifact.mjs annotations <id-or-url> with default output, --json, or --svg
    Then comments with quotes, section headings, and stroke summaries are printed
    And no bearer tokens, owner keys, or link passwords appear in stdout or stderr

  Scenario: Undo, redo, and erase drawn strokes without hijacking text inputs
    Given a rendered artifact with drawn ink strokes
    When the viewer presses Cmd+Z or Cmd+Shift+Z outside editable inputs
    Then the stroke history undoes or redoes cleanly and syncs with /api/artifacts/:id/annotations
    And when the viewer toggles the Eraser tool and drags across a stroke
    Then intersected strokes are removed as one undoable step and clicking an ink swatch switches back to Draw mode
    And the floating toolbar omits the SVG export button while keeping server drawingSvg and CLI --svg intact

  Scenario: Phone-first draw bar adapts cleanly without horizontal overflow
    Given a rendered artifact or scratchpad on a narrow touch phone viewport (375px to 402px)
    When the viewer opens the page and activates Draw or Eraser mode
    Then the floating draw dock stays within the viewport above env(safe-area-inset-bottom) with zero horizontal overflow
    And desktop-only right-click hint text is hidden on touch devices
    And Draw and Eraser modes lock touch scrolling while active and restore normal scroll when Done is tapped
    And desktop viewports retain the single-row floating annotation pill unchanged

  Scenario: Pressure strokes are stored and exported without changing fixed-width strokes
    Given a published public HTML artifact
    When a viewer posts a stroke whose points carry stylus pressure "p" between 0 and 1
    Then the stroke is saved with its pressure and drawingSvg renders it as a filled variable-width outline
    And a stroke without pressure is saved and exported exactly as before
    And a pressure outside 0 to 1 is rejected with 400

  Scenario: Apple Pencil draws while fingers scroll (Pencil-only mode)
    Given a rendered artifact or scratchpad on a touch tablet
    When the viewer touches plain content with the Pencil
    Then Draw mode starts and the first down-stroke is captured
    And Pencil-only mode turns on so the page allows finger pan and pinch-zoom and fingers leave no ink
    And tapping the Pencil-only toggle lets fingers draw again
    And a Pencil tap on a link, button, input, or the toolbar still clicks normally

  Scenario: Palm rejection keeps resting hands from leaving marks
    Given the viewer is drawing with the Pencil
    When a touch lands during the stroke, within the cooldown after the Pencil lifts, or with a very large contact area
    Then no stroke is created for that touch
    And a touch stroke that began before the Pencil landed is discarded

  Scenario: Pencil strokes are smooth, pressure-sensitive, and never stuck
    Given the viewer draws with the Pencil
    When pointermove events carry coalesced sub-frame samples and varying pressure
    Then every sample at least 1px apart is captured and the stroke renders tapered
    And a Pencil with flat pressure draws a normal fixed-width stroke
    And pointercancel or lost pointer capture removes the unfinished stroke and leaves drawing usable

  Scenario: Pencil hover preview and barrel eraser
    Given the viewer holds the Pencil above the artifact
    When the Pencil hovers without touching
    Then a ring in the ink colour follows the nib and hides on touch-down, on leaving the page, and over the toolbar
    And holding the barrel eraser button erases strokes without leaving Draw mode

  Scenario: iPad gets the full touch drawing dock
    Given a rendered artifact on a touch tablet (768px to 1366px wide, coarse pointer)
    When the viewer draws with the Pencil
    Then the centred two-row dock shows Draw, Erase, Pencil only, colours, stroke sizes, Undo, Redo, Hide, Clear, and Done with touch-sized targets and no overlap or overflow
    And a desktop mouse (fine pointer) keeps the compact bottom-right pill
