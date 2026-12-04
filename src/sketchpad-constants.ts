// Pure constants for the built-in Blank Canvas (Sketch & Type) document.
// Kept free of Worker/Hono imports so Node-side tests importing src/wrap.ts
// never pull in cloudflare:workers.
export const SCRATCHPAD_ID = "scratchpad";
export const SCRATCHPAD_PATH = `/a/${SCRATCHPAD_ID}`;
export const SCRATCHPAD_TITLE = "Blank Canvas — Sketch & Type";
export const SCRATCHPAD_DESCRIPTION =
  "Blank document for freehand sketching, persistent notes, and quote comments.";
export const SCRATCHPAD_FAVICON = "✏️";
export const BLANK_DOC_STATE_KEY = "document";
