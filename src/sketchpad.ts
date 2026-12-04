// Built-in Blank Canvas (Sketch & Type) document.
//
// - Canonical pinned scratchpad lives at /a/scratchpad (also /sketchpad -> 302).
// - Stored as a real artifact in D1/R2 with oa.db server-persisted state
//   (key: "document") and full whole-document annotations (strokes + quote comments).
// - POST /api/blank creates a fresh standalone Blank Canvas artifact with its own URL.
import type { Context } from "hono";
import { Hono } from "hono";
import type { AppContext } from "./api";
import { artifactUrl, storeFrom } from "./api";
import { keyGrant } from "./keys";
import {
  BLANK_DOC_STATE_KEY,
  SCRATCHPAD_DESCRIPTION,
  SCRATCHPAD_FAVICON,
  SCRATCHPAD_ID,
  SCRATCHPAD_PATH,
  SCRATCHPAD_TITLE,
} from "./sketchpad-constants";
import type { ArtifactRecord, StateMode } from "./store";
import { generateId, generateWriteToken, sha256Hex } from "./tokens";

export {
  BLANK_DOC_STATE_KEY,
  SCRATCHPAD_DESCRIPTION,
  SCRATCHPAD_FAVICON,
  SCRATCHPAD_ID,
  SCRATCHPAD_PATH,
  SCRATCHPAD_TITLE,
};

const NO_STORE = { "cache-control": "private, no-store" };

function escapeText(text: string): string {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

// True when this deployment has an owner access key configured (either via the
// bootstrap OWNER_KEY_SHA256 secret or an active owner row in access_keys).
export async function hasOwnerProtection(
  c: Context<AppContext>,
): Promise<boolean> {
  const ownerHash = (
    c.env as { OWNER_KEY_SHA256?: string }
  ).OWNER_KEY_SHA256?.trim();
  if (ownerHash) return true;
  return storeFrom(c).hasActiveOwnerKey();
}

export async function desiredBlankStateMode(
  c: Context<AppContext>,
): Promise<StateMode> {
  return (await hasOwnerProtection(c)) ? "owner" : "public";
}

// Lazily create the canonical pinned scratchpad artifact if absent, and keep
// its stateMode aligned with whether owner-key protection is active.
export async function ensureScratchpad(
  c: Context<AppContext>,
): Promise<ArtifactRecord> {
  const store = storeFrom(c);
  const mode = await desiredBlankStateMode(c);
  const existing = await store.get(SCRATCHPAD_ID);
  if (existing !== null) {
    if (existing.stateMode !== mode) {
      await store.setStateMode(SCRATCHPAD_ID, mode);
      return { ...existing, stateMode: mode };
    }
    return existing;
  }

  const tokenHash = await sha256Hex(generateWriteToken());
  try {
    const created = await store.create(
      SCRATCHPAD_ID,
      tokenHash,
      {
        content: buildBlankDocumentHtml({ isPinned: true }),
        format: "html",
        title: SCRATCHPAD_TITLE,
        description: SCRATCHPAD_DESCRIPTION,
        favicon: SCRATCHPAD_FAVICON,
        label: null,
        encrypted: null,
      },
      null,
      { ownerId: "", orgId: null, visibility: "public" },
    );
    await store.setStateMode(SCRATCHPAD_ID, mode);
    return { ...created, stateMode: mode };
  } catch {
    // Concurrent cold-start race: another request inserted SCRATCHPAD_ID first.
    const raced = await store.get(SCRATCHPAD_ID);
    if (raced !== null) {
      if (raced.stateMode !== mode) {
        await store.setStateMode(SCRATCHPAD_ID, mode);
        return { ...raced, stateMode: mode };
      }
      return raced;
    }
    throw new Error("failed to initialize scratchpad");
  }
}

export interface BlankDocumentOptions {
  isPinned?: boolean;
  defaultTitle?: string;
}

// Self-contained HTML fragment rendered inside the standard sandboxed artifact
// iframe (frameDocument). Inherits viewer --oa-* theme tokens, whole-document
// annotations (hold-right-click draw, Draw/Eraser/Undo/Redo, double-right-click
// quote comments), and persists title/body/surface to D1 via window.oa.db.
export function buildBlankDocumentHtml(
  options: BlankDocumentOptions = {},
): string {
  const isPinned = options.isPinned === true;
  const placeholderTitle = options.defaultTitle?.trim() || "Untitled canvas";
  const subtitle = isPinned
    ? "Pinned scratchpad · auto-saved"
    : "Blank canvas · auto-saved";

  return `<style>
  :root {
    --pad-dot: color-mix(in oklab, var(--oa-fg), transparent 84%);
    --pad-grid: color-mix(in oklab, var(--oa-fg), transparent 91%);
    --pad-paper: var(--oa-bg);
    --pad-subtle: color-mix(in oklab, var(--oa-fg), transparent 95%);
    --pad-saved: #16a34a;
    --pad-saving: #d97706;
  }
  :root[data-theme="dark"] {
    --pad-dot: color-mix(in oklab, var(--oa-fg), transparent 82%);
    --pad-grid: color-mix(in oklab, var(--oa-fg), transparent 90%);
    --pad-saved: #4ade80;
    --pad-saving: #fbbf24;
  }
  html, body {
    min-height: 100%;
    background: var(--pad-paper);
    color: var(--oa-fg);
  }
  html[data-surface="dots"] body {
    background-image: radial-gradient(circle, var(--pad-dot) 1.15px, transparent 1.15px);
    background-size: 24px 24px;
    background-position: 0 0;
  }
  html[data-surface="grid"] body {
    background-image:
      linear-gradient(to right, var(--pad-grid) 1px, transparent 1px),
      linear-gradient(to bottom, var(--pad-grid) 1px, transparent 1px);
    background-size: 28px 28px;
  }
  .oa-pad-bar {
    position: sticky;
    top: 0;
    z-index: 20;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 10px 20px;
    background: color-mix(in oklab, var(--oa-bg), transparent 14%);
    backdrop-filter: blur(10px);
    -webkit-backdrop-filter: blur(10px);
    border-bottom: 1px solid color-mix(in oklab, var(--oa-border), transparent 30%);
    font-size: 12px;
    color: var(--oa-muted);
    user-select: none;
  }
  .oa-pad-bar-left,
  .oa-pad-bar-right {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }
  .oa-pad-status {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 12px;
    color: var(--oa-muted);
    font-variant-numeric: tabular-nums;
  }
  .oa-pad-dot {
    width: 7px;
    height: 7px;
    border-radius: 999px;
    background: var(--oa-muted);
    opacity: .6;
    transition: background .15s, opacity .15s;
  }
  .oa-pad-status[data-state="saved"] .oa-pad-dot {
    background: var(--pad-saved);
    opacity: 1;
  }
  .oa-pad-status[data-state="saving"] .oa-pad-dot,
  .oa-pad-status[data-state="dirty"] .oa-pad-dot {
    background: var(--pad-saving);
    opacity: 1;
  }
  .oa-pad-status[data-state="readonly"] .oa-pad-dot,
  .oa-pad-status[data-state="error"] .oa-pad-dot {
    background: var(--oa-danger);
    opacity: 1;
  }
  .oa-pad-sep {
    opacity: .4;
  }
  .oa-pad-seg {
    display: inline-flex;
    align-items: center;
    padding: 2px;
    border: 1px solid var(--oa-border);
    border-radius: 8px;
    background: var(--oa-surface);
  }
  .oa-pad-seg button {
    border: 0;
    background: transparent;
    color: var(--oa-muted);
    font: inherit;
    font-size: 11.5px;
    font-weight: 500;
    padding: 4px 9px;
    border-radius: 6px;
    cursor: pointer;
    transition: background .12s, color .12s;
  }
  .oa-pad-seg button:hover {
    color: var(--oa-fg);
  }
  .oa-pad-seg button[aria-pressed="true"] {
    background: var(--oa-bg);
    color: var(--oa-fg);
    box-shadow: 0 1px 2px rgba(0, 0, 0, .08);
  }
  .oa-pad-btn {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 28px;
    padding: 0 10px;
    border: 1px solid var(--oa-border);
    border-radius: 8px;
    background: var(--oa-bg);
    color: var(--oa-fg);
    font: inherit;
    font-size: 12px;
    font-weight: 500;
    cursor: pointer;
    transition: background .12s, border-color .12s;
  }
  .oa-pad-btn:hover {
    background: var(--oa-surface);
    border-color: color-mix(in oklab, var(--oa-fg), transparent 72%);
  }
  .oa-pad-btn:disabled {
    opacity: .55;
    cursor: wait;
  }
  .oa-pad-btn-unlock {
    border-color: var(--oa-accent);
    color: var(--oa-accent);
  }
  .oa-pad-sheet {
    max-width: 900px;
    margin: 0 auto;
    padding: 44px 32px 140px;
    min-height: calc(100vh + 420px);
  }
  .oa-pad-title {
    margin: 0 0 14px;
    font-size: clamp(1.75rem, 3.2vw, 2.35rem);
    font-weight: 700;
    line-height: 1.2;
    letter-spacing: -0.025em;
    color: var(--oa-fg);
    outline: none;
    white-space: pre-wrap;
    word-break: break-word;
    min-height: 1.25em;
  }
  .oa-pad-body {
    font-size: 16px;
    line-height: 1.75;
    color: var(--oa-fg);
    outline: none;
    white-space: pre-wrap;
    word-break: break-word;
    min-height: 70vh;
    padding-bottom: 120px;
  }
  .oa-pad-title:empty::before,
  .oa-pad-body:empty::before {
    content: attr(data-placeholder);
    color: var(--oa-muted);
    opacity: .62;
    pointer-events: none;
  }
  .oa-pad-hint {
    margin: 0 0 26px;
    font-size: 12.5px;
    color: var(--oa-muted);
    opacity: .85;
    user-select: none;
  }
  .oa-pad-hint kbd {
    display: inline-block;
    padding: 1px 5px;
    border: 1px solid var(--oa-border);
    border-radius: 4px;
    background: var(--oa-surface);
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 11px;
    color: var(--oa-fg);
  }
  @media (pointer: coarse), (hover: none), (max-width: 640px) {
    .oa-pad-hint { display: none; }
  }
  @media (max-width: 640px) {
    .oa-pad-bar { padding: 8px 12px; }
    .oa-pad-sheet { padding: 28px 18px calc(140px + env(safe-area-inset-bottom, 0px)); }
  }
</style>

<header class="oa-pad-bar" data-oa-pad-chrome>
  <div class="oa-pad-bar-left">
    <span class="oa-pad-status" id="oa-pad-status" data-state="loading" role="status" aria-live="polite">
      <span class="oa-pad-dot" aria-hidden="true"></span>
      <span id="oa-pad-status-text">Loading…</span>
    </span>
    <span class="oa-pad-sep" aria-hidden="true">·</span>
    <span>${escapeText(subtitle)}</span>
    <button type="button" class="oa-pad-btn oa-pad-btn-unlock" id="oa-pad-unlock" hidden>Unlock in Pages</button>
  </div>
  <div class="oa-pad-bar-right">
    <div class="oa-pad-seg" role="group" aria-label="Canvas surface">
      <button type="button" data-surface-btn="dots" aria-pressed="true">Dots</button>
      <button type="button" data-surface-btn="grid" aria-pressed="false">Grid</button>
      <button type="button" data-surface-btn="plain" aria-pressed="false">Plain</button>
    </div>
    <button type="button" class="oa-pad-btn" id="oa-pad-new" title="Create a fresh standalone blank document">+ New Blank</button>
  </div>
</header>

<main class="oa-pad-sheet" id="oa-pad-sheet">
  <h1
    id="oa-pad-title"
    class="oa-pad-title"
    contenteditable="plaintext-only"
    data-placeholder="${escapeText(placeholderTitle)}"
    aria-label="Document title"
    spellcheck="true"
  ></h1>
  <p class="oa-pad-hint" data-oa-pad-chrome>
    Type anywhere below · Hold <kbd>Right-Click</kbd> to sketch · Double <kbd>Right-Click</kbd> highlighted text to quote comment · <kbd>⌘Z</kbd> to undo
  </p>
  <div
    id="oa-pad-body"
    class="oa-pad-body"
    contenteditable="plaintext-only"
    data-placeholder="Start typing notes, ideas, or paste an outline…"
    aria-label="Document body"
    spellcheck="true"
  ></div>
</main>

<script>
(function () {
  var STATE_KEY = "${BLANK_DOC_STATE_KEY}";
  var SAVE_DELAY_MS = 450;
  var titleEl = document.getElementById("oa-pad-title");
  var bodyEl = document.getElementById("oa-pad-body");
  var statusEl = document.getElementById("oa-pad-status");
  var statusText = document.getElementById("oa-pad-status-text");
  var unlockBtn = document.getElementById("oa-pad-unlock");
  var newBtn = document.getElementById("oa-pad-new");
  var surfaceBtns = Array.prototype.slice.call(
    document.querySelectorAll("[data-surface-btn]")
  );

  // Fallback for browsers without contenteditable="plaintext-only".
  [titleEl, bodyEl].forEach(function (el) {
    if (!el) return;
    if (!el.isContentEditable) el.setAttribute("contenteditable", "true");
    el.addEventListener("paste", function (ev) {
      var text = ev.clipboardData && ev.clipboardData.getData("text/plain");
      if (typeof text !== "string") return;
      ev.preventDefault();
      if (el === titleEl) text = text.replace(/[\\r\\n]+/g, " ");
      if (document.execCommand) {
        document.execCommand("insertText", false, text);
      } else {
        el.textContent = (el.textContent || "") + text;
        el.dispatchEvent(new Event("input", { bubbles: true }));
      }
    });
  });

  var currentSurface = "dots";
  var saveTimer = null;
  var dirty = false;
  var saving = false;
  var readOnly = false;
  var hydrated = false;
  var lastSavedJson = "";

  function setStatus(state, text) {
    if (statusEl) statusEl.setAttribute("data-state", state);
    if (statusText) statusText.textContent = text;
    if (unlockBtn) unlockBtn.hidden = state !== "readonly";
  }

  function applySurface(surface) {
    var s = surface === "plain" || surface === "grid" || surface === "dots" ? surface : "dots";
    currentSurface = s;
    document.documentElement.setAttribute("data-surface", s);
    surfaceBtns.forEach(function (btn) {
      btn.setAttribute("aria-pressed", String(btn.getAttribute("data-surface-btn") === s));
    });
  }

  function readElText(el) {
    if (!el) return "";
    // Normalise trailing browser sentinel newline on empty contenteditable.
    var raw = el.innerText !== undefined ? el.innerText : (el.textContent || "");
    if (raw === "\\n") return "";
    return raw.replace(/\\r\\n/g, "\\n");
  }

  function writeElText(el, value) {
    if (!el) return;
    var next = typeof value === "string" ? value : "";
    if (readElText(el) === next) return;
    el.textContent = next;
  }

  function snapshot() {
    return {
      title: readElText(titleEl).replace(/[\\r\\n]+/g, " ").trim(),
      body: readElText(bodyEl),
      surface: currentSurface
    };
  }

  function applyDoc(val) {
    if (!val || typeof val !== "object") {
      applySurface("dots");
      return;
    }
    writeElText(titleEl, typeof val.title === "string" ? val.title : "");
    writeElText(bodyEl, typeof val.body === "string" ? val.body : "");
    applySurface(typeof val.surface === "string" ? val.surface : "dots");
    lastSavedJson = JSON.stringify(snapshot());
    try {
      window.dispatchEvent(new Event("oa:document-hydrated"));
    } catch (e) {}
  }

  function flushSave() {
    if (saveTimer) {
      clearTimeout(saveTimer);
      saveTimer = null;
    }
    if (!hydrated || !dirty || readOnly) return;
    if (!window.oa || !window.oa.db) return;
    var snap = snapshot();
    var serialized = JSON.stringify(snap);
    if (serialized === lastSavedJson) {
      dirty = false;
      setStatus("saved", "Saved");
      return;
    }
    if (saving) {
      saveTimer = setTimeout(flushSave, 200);
      return;
    }
    saving = true;
    dirty = false;
    setStatus("saving", "Saving…");
    window.oa.db.set(STATE_KEY, snap).then(function () {
      saving = false;
      lastSavedJson = serialized;
      if (dirty) {
        scheduleSave();
      } else {
        setStatus("saved", "Saved");
      }
    }).catch(function (err) {
      saving = false;
      var status = err && typeof err.status === "number" ? err.status : 0;
      if (status === 401 || status === 403) {
        readOnly = true;
        setStatus("readonly", "Read-only");
      } else {
        dirty = true;
        setStatus("error", "Save failed");
      }
    });
  }

  function scheduleSave() {
    if (!hydrated) return;
    if (readOnly) {
      setStatus("readonly", "Read-only");
      return;
    }
    dirty = true;
    setStatus("dirty", "Unsaved…");
    if (saveTimer) clearTimeout(saveTimer);
    saveTimer = setTimeout(flushSave, SAVE_DELAY_MS);
  }

  if (titleEl) {
    titleEl.addEventListener("keydown", function (ev) {
      if (ev.key === "Enter") {
        ev.preventDefault();
        if (bodyEl) bodyEl.focus();
      }
    });
    titleEl.addEventListener("input", scheduleSave);
  }
  if (bodyEl) {
    bodyEl.addEventListener("input", scheduleSave);
  }

  surfaceBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      applySurface(btn.getAttribute("data-surface-btn"));
      scheduleSave();
    });
  });

  if (unlockBtn) {
    unlockBtn.addEventListener("click", function () {
      try {
        window.parent.postMessage({ type: "oa:nav:directory" }, "*");
      } catch (e) {}
    });
  }

  var pendingNewId = null;
  if (newBtn) {
    newBtn.addEventListener("click", function () {
      if (newBtn.disabled) return;
      flushSave();
      newBtn.disabled = true;
      newBtn.textContent = "Creating…";
      pendingNewId = "blank-" + Date.now() + "-" + Math.random().toString(36).slice(2, 7);
      try {
        window.parent.postMessage({ type: "oa:blank:create", id: pendingNewId }, "*");
      } catch (e) {
        newBtn.disabled = false;
        newBtn.textContent = "+ New Blank";
      }
    });
  }

  window.addEventListener("message", function (ev) {
    var m = ev.data;
    if (!m || typeof m !== "object" || m.type !== "oa:blank:reply") return;
    if (pendingNewId && m.id !== pendingNewId) return;
    pendingNewId = null;
    if (newBtn) {
      newBtn.disabled = false;
      newBtn.textContent = "+ New Blank";
    }
    if (!m.ok) {
      if (m.status === 401 || m.status === 403) {
        readOnly = true;
        setStatus("readonly", "Unlock to create");
      } else {
        setStatus("error", m.error || "Could not create blank doc");
      }
    }
  });

  document.addEventListener("visibilitychange", function () {
    if (document.visibilityState === "hidden") flushSave();
  });
  window.addEventListener("pagehide", flushSave);

  applySurface("dots");

  if (window.oa && window.oa.db) {
    window.oa.db.get(STATE_KEY).then(function (doc) {
      if (doc && doc.value) {
        applyDoc(doc.value);
        setStatus("saved", "Saved");
      } else {
        lastSavedJson = JSON.stringify(snapshot());
        setStatus("saved", "Ready");
      }
      hydrated = true;
      window.oa.db.onChange(function (changes) {
        if (!Array.isArray(changes) || dirty || saving) return;
        for (var i = 0; i < changes.length; i++) {
          if (changes[i].key === STATE_KEY && changes[i].value) {
            var active = document.activeElement;
            if (active === titleEl || active === bodyEl) return;
            applyDoc(changes[i].value);
            setStatus("saved", "Saved");
          }
        }
      });
    }).catch(function () {
      hydrated = true;
      setStatus("error", "Offline");
    });
  } else {
    hydrated = true;
    setStatus("error", "Storage unavailable");
  }
})();
</script>`;
}

// Authorize POST /api/blank:
// - Owner key (X-OA-Key) is always allowed (browser 1-click "+ New Blank").
// - When CREATE_TOKEN is configured, valid Bearer CREATE_TOKEN is allowed.
// - When OWNER_KEY_SHA256 / active owner key is configured without CREATE_TOKEN,
//   require the owner key (never expose unauthenticated creation).
// - When neither is configured (open self-host / local dev), delegate to authorizeCreate.
async function canCreateBlank(c: Context<AppContext>): Promise<boolean> {
  const grant = await keyGrant(c);
  if (grant.kind === "owner") return true;
  const createToken = (c.env as { CREATE_TOKEN?: string }).CREATE_TOKEN?.trim();
  const ownerProtected = await hasOwnerProtection(c);
  if (createToken) {
    return (await c.get("authorizer").authorizeCreate(c)) !== null;
  }
  if (ownerProtected) return false;
  return (await c.get("authorizer").authorizeCreate(c)) !== null;
}

export const sketchpadApi = new Hono<AppContext>();

sketchpadApi.post("/blank", async (c) => {
  if (!(await canCreateBlank(c))) {
    return c.json({ error: "unauthorized" }, 401, NO_STORE);
  }

  let rawTitle = "";
  const contentType = c.req.header("content-type") ?? "";
  if (contentType.includes("application/json")) {
    try {
      const body = await c.req.json<Record<string, unknown>>();
      if (typeof body?.title === "string") {
        rawTitle = body.title.replace(/\s+/g, " ").trim().slice(0, 140);
      }
    } catch {
      return c.json({ error: "request body must be JSON" }, 400, NO_STORE);
    }
  }

  const title = rawTitle || "Blank Canvas";
  const id = generateId();
  const tokenHash = await sha256Hex(generateWriteToken());
  const store = storeFrom(c);
  const mode = await desiredBlankStateMode(c);

  await store.create(
    id,
    tokenHash,
    {
      content: buildBlankDocumentHtml({
        isPinned: false,
        defaultTitle: title,
      }),
      format: "html",
      title,
      description: SCRATCHPAD_DESCRIPTION,
      favicon: "📝",
      label: null,
      encrypted: null,
    },
    null,
    { ownerId: "", orgId: null, visibility: "public" },
  );
  await store.setStateMode(id, mode);

  if (rawTitle) {
    await store.putState(
      id,
      BLANK_DOC_STATE_KEY,
      JSON.stringify({ title: rawTitle, body: "", surface: "dots" }),
      null,
      500,
    );
  }

  return c.json(
    {
      id,
      url: artifactUrl(c, id),
      title,
    },
    201,
    NO_STORE,
  );
});
