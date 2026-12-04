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

