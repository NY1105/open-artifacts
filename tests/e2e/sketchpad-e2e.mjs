#!/usr/bin/env node
// Real headless Chrome E2E verification for the Blank Canvas / Sketchpad feature:
// 1. Directory (/a/) unlocked with owner key shows pinned Blank Canvas card ABOVE chronological rows + Navbar Sketchpad button
// 2. Clicking Navbar Sketchpad button navigates to /a/scratchpad
// 3. Typing title + body + surface toggle auto-saves to D1 ("Saved") and persists across reload
// 4. Sketching (hold-right-click), Eraser, Cmd+Z / Cmd+Shift+Z (native in text, stroke undo outside text), and double-right-click quote comment on typed text persist across reload
// 5. Clicking "+ New Blank" creates a fresh standalone blank doc URL that persists independently
// 6. CLI `annotations` reads back BOTH typed document text AND comments/strokes

import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const CLI = join(ROOT, "skills/using-open-artifacts/scripts/artifact.mjs");
const WRANGLER_BIN = join(ROOT, "node_modules/.bin/wrangler");
const PORT = 8792;
const BASE_URL = `http://127.0.0.1:${PORT}`;
const OWNER_KEY = "oak_e2e_sketchpad_owner_key_0123456789abcdef";
const OWNER_KEY_SHA256 = createHash("sha256").update(OWNER_KEY).digest("hex");

function findChrome() {
  const candidates = [
    process.env.OPEN_ARTIFACTS_CHROME,
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
  ].filter(Boolean);
  for (const p of candidates) {
    if (existsSync(p)) return p;
  }
  throw new Error("Could not find Chrome/Chromium binary");
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function waitForHealth(url, timeoutMs = 30000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${url}/health`);
      if (res.ok) return;
    } catch {}
    await sleep(250);
  }
  throw new Error(`Timed out waiting for ${url}/health`);
}

class CdpClient {
  constructor(ws) {
    this.ws = ws;
    this.id = 0;
    this.inflight = new Map();
    this.listeners = new Map();
    ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id && this.inflight.has(msg.id)) {
        const p = this.inflight.get(msg.id);
        this.inflight.delete(msg.id);
        if (msg.error) p.reject(new Error(msg.error.message ?? "CDP error"));
        else p.resolve(msg.result);
      } else if (msg.method) {
        const list = this.listeners.get(msg.method) ?? [];
        for (const fn of list) fn(msg.params, msg.sessionId);
      }
    });
  }
  on(method, fn) {
    if (!this.listeners.has(method)) this.listeners.set(method, []);
    this.listeners.get(method).push(fn);
  }
  send(method, params = {}, sessionId) {
    return new Promise((resolveFn, rejectFn) => {
      const id = ++this.id;
      this.inflight.set(id, { resolve: resolveFn, reject: rejectFn });
      const payload = sessionId
        ? { id, method, params, sessionId }
        : { id, method, params };
      this.ws.send(JSON.stringify(payload));
    });
  }
  close() {
    try {
      this.ws.close();
    } catch {}
  }
}

async function launchChrome(userDataDir) {
  const chromeBin = findChrome();
  const proc = spawn(
    chromeBin,
    [
      "--headless=new",
      "--disable-gpu",
      "--use-mock-keychain",
      "--password-store=basic",
      "--no-first-run",
      "--no-default-browser-check",
      "--remote-debugging-port=0",
      "--window-size=1280,900",
      `--user-data-dir=${userDataDir}`,
      "about:blank",
    ],
    { stdio: ["ignore", "ignore", "pipe"] },
  );
  const wsUrl = await new Promise((resolveUrl, rejectUrl) => {
    let buf = "";
    const t = setTimeout(
      () => rejectUrl(new Error("Chrome DevTools startup timeout")),
      15000,
    );
    proc.stderr.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      const m = buf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
      if (m) {
        clearTimeout(t);
        resolveUrl(m[1]);
      }
    });
    proc.once("exit", (code) => {
      clearTimeout(t);
      rejectUrl(new Error(`Chrome exited early (${code})`));
    });
  });
  const httpBase = wsUrl
    .replace(/^ws:\/\//, "http://")
    .replace(/\/devtools\/browser\/.*$/, "");
  const targets = await (await fetch(`${httpBase}/json/list`)).json();
  const pageTarget =
    targets.find((t) => t.type === "page" && t.webSocketDebuggerUrl) ??
    targets[0];
  const ws = new WebSocket(pageTarget.webSocketDebuggerUrl);
  await new Promise((res, rej) => {
    ws.addEventListener("open", res, { once: true });
    ws.addEventListener("error", () => rej(new Error("CDP WS error")), {
      once: true,
    });
  });
  return { proc, cdp: new CdpClient(ws) };
}

async function main() {
  const tmpDir = mkdtempSync(join(tmpdir(), "oa-e2e-pad-"));
  const persistDir = join(tmpDir, "wrangler-state");
  const chromeDir = join(tmpDir, "chrome-profile");

  console.log(`Starting local wrangler dev on ${BASE_URL}...`);
  const wrangler = spawn(
    WRANGLER_BIN,
    [
      "dev",
      "--ip",
      "127.0.0.1",
      "--port",
      String(PORT),
      "--persist-to",
      persistDir,
      "--local",
      "--var",
      `OWNER_KEY_SHA256:${OWNER_KEY_SHA256}`,
    ],
    { cwd: ROOT, stdio: ["ignore", "ignore", "pipe"] },
  );
  let wranglerStderr = "";
  wrangler.stderr.on("data", (c) => {
    wranglerStderr += c.toString("utf8");
  });

  let chrome = null;
  try {
    await waitForHealth(BASE_URL);
    console.log("Worker healthy. Publishing sample artifact for directory...");

    const createRes = await fetch(`${BASE_URL}/api/artifacts`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        title: "Regular Artifact",
        description: "Chronological sample artifact",
        favicon: "📄",
        format: "html",
        content: "<main style='padding:24px'><h1>Regular</h1></main>",
      }),
    });
    assert.equal(createRes.status, 201, "Failed to create regular artifact");

    chrome = await launchChrome(chromeDir);
    const { cdp } = chrome;
    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Target.setAutoAttach", {
      autoAttach: true,
      waitForDebuggerOnStart: false,
      flatten: true,
    });

    const iframeSessions = new Set();
    const frameContexts = new Map();
    cdp.on("Target.attachedToTarget", async (params) => {
      if (params.targetInfo?.type === "iframe") {
        iframeSessions.add(params.sessionId);
        try {
          await cdp.send("Runtime.enable", {}, params.sessionId);
        } catch {}
      }
    });
    cdp.on("Runtime.executionContextCreated", (params, sessionId) => {
      if (!sessionId && params.context?.auxData?.frameId) {
        if (params.context.auxData.isDefault) {
          frameContexts.set(params.context.auxData.frameId, params.context.id);
        }
      }
    });

    async function evalHost(expression) {
      const r = await cdp.send("Runtime.evaluate", {
        expression,
        returnByValue: true,
        awaitPromise: true,
      });
      if (r.exceptionDetails) {
        throw new Error(
          `Host eval failed: ${r.exceptionDetails.text} ${r.exceptionDetails.exception?.description ?? ""}`,
        );
      }
      return r.result?.value;
    }

    async function evalFrame(handle, expression) {
      const r = await cdp.send(
        "Runtime.evaluate",
        {
          expression,
          returnByValue: true,
          awaitPromise: true,
          ...(handle.contextId ? { contextId: handle.contextId } : {}),
        },
        handle.sessionId,
      );
      if (r.exceptionDetails) {
        throw new Error(
          `Frame eval failed: ${r.exceptionDetails.text} ${r.exceptionDetails.exception?.description ?? ""}`,
        );
      }
      return r.result?.value;
    }

    async function waitForSubframe(_expectedPath, timeoutMs = 15000) {
      const deadline = Date.now() + timeoutMs;
      while (Date.now() < deadline) {
        for (const sid of iframeSessions) {
          try {
            const ready = await cdp.send(
              "Runtime.evaluate",
              {
                expression: `Boolean(document.getElementById("oa-ann-layer") && document.getElementById("oa-pad-sheet"))`,
                returnByValue: true,
              },
              sid,
            );
            if (ready?.result?.value === true) return { sessionId: sid };
          } catch {}
        }
        try {
          const tree = await cdp.send("Page.getFrameTree");
          for (const child of tree.frameTree.childFrames || []) {
            const ctxId = frameContexts.get(child.frame.id);
            if (!ctxId) continue;
            const ready = await cdp.send("Runtime.evaluate", {
              contextId: ctxId,
              expression: `Boolean(document.getElementById("oa-ann-layer") && document.getElementById("oa-pad-sheet"))`,
              returnByValue: true,
            });
            if (ready?.result?.value === true) return { contextId: ctxId };
          }
        } catch {}
        await sleep(150);
      }
      throw new Error(`Timed out waiting for sketchpad iframe`);
    }

    async function waitForCondition(fn, label, timeoutMs = 10000) {
      const deadline = Date.now() + timeoutMs;
      while (Date.now() < deadline) {
        if (await fn()) return;
        await sleep(120);
      }
      throw new Error(`Timed out waiting for: ${label}`);
    }

    // --- TEST 1: Directory shows Pinned Blank Canvas at top + Navbar Sketchpad button ---
    await cdp.send("Page.navigate", { url: `${BASE_URL}/a/` });
    await waitForCondition(
      () => evalHost(`!!document.getElementById("oa-key-form")`),
      "directory key form",
    );

    // Unlock directory with owner key.
    await evalHost(`(() => {
      const input = document.getElementById("oa-key");
      input.value = ${JSON.stringify(OWNER_KEY)};
      document.getElementById("oa-key-form").requestSubmit();
    })()`);

    await waitForCondition(
      () =>
        evalHost(
          `!document.getElementById("oa-dir-list").hidden && document.querySelectorAll("#oa-dir-rows li").length >= 1`,
        ),
      "directory list unlocked",
    );

    const dirCheck = await evalHost(`(() => {
      const pinned = document.getElementById("oa-dir-pinned");
      const rows = document.getElementById("oa-dir-rows");
      const navBtn = document.querySelector(".oa-nav-sketchpad");
      const pRect = pinned.getBoundingClientRect();
      const rRect = rows.getBoundingClientRect();
      return {
        pinnedVisible: pRect.height > 20,
        pinnedAboveRows: pRect.bottom <= rRect.top + 2,
        pinnedTitle: pinned.querySelector(".oa-dir-pinned-title")?.textContent,
        badge: pinned.querySelector(".oa-dir-pin-badge")?.textContent,
        pinnedHref: pinned.querySelector(".oa-dir-pinned-card")?.getAttribute("href"),
        navText: navBtn?.textContent?.trim(),
        navHref: navBtn?.getAttribute("href"),
        rowsContainScratchpad: rows.textContent.includes("Blank Canvas — Sketch & Type"),
      };
    })()`);
    assert.equal(dirCheck.pinnedVisible, true, "Pinned card not visible");
    assert.equal(
      dirCheck.pinnedAboveRows,
      true,
      `Pinned card must be above chronological rows: ${JSON.stringify(dirCheck)}`,
    );
    assert.equal(dirCheck.pinnedTitle, "Blank Canvas — Sketch & Type");
    assert.equal(dirCheck.badge, "Pinned");
    assert.equal(dirCheck.pinnedHref, "/a/scratchpad");
    assert.equal(dirCheck.navText, "Sketchpad");
    assert.equal(dirCheck.navHref, "/a/scratchpad");
    assert.equal(
      dirCheck.rowsContainScratchpad,
      false,
      "Scratchpad should not be duplicated in chronological rows",
    );
    console.log(
      "PASS 1/6: Directory pins Blank Canvas above chronological artifacts and shows Navbar Sketchpad button.",
    );

    // --- TEST 2: Clicking Navbar Sketchpad button navigates to /a/scratchpad ---
    iframeSessions.clear();
    frameContexts.clear();
    await evalHost(`document.querySelector(".oa-nav-sketchpad").click()`);
    await waitForCondition(
      () => evalHost(`location.pathname === "/a/scratchpad"`),
      "navigation to /a/scratchpad",
    );
    let frameCtx = await waitForSubframe("/a/scratchpad/frame");
    await waitForCondition(
      () =>
        evalFrame(
          frameCtx,
          `document.getElementById("oa-pad-status")?.getAttribute("data-state") === "saved"`,
        ),
      "scratchpad hydrated",
    );
    const navActive = await evalHost(
      `document.querySelector(".oa-nav-sketchpad")?.getAttribute("aria-current")`,
    );
    assert.equal(navActive, "page", "Navbar Sketchpad should be active");
    console.log(
      "PASS 2/6: Clicking Navbar Sketchpad navigates directly to /a/scratchpad.",
    );

    // --- TEST 3: Typing auto-saves to D1 and persists across reload ---
    await evalFrame(
      frameCtx,
      `(() => {
        const t = document.getElementById("oa-pad-title");
        const b = document.getElementById("oa-pad-body");
        t.focus();
        t.textContent = "Morning Brainstorm";
        t.dispatchEvent(new Event("input", { bubbles: true }));
        b.focus();
        b.textContent = "First architecture note\\nSecond critical takeaway for review";
        b.dispatchEvent(new Event("input", { bubbles: true }));
        document.querySelector('[data-surface-btn="grid"]').click();
      })()`,
    );

    // Wait for debounced auto-save to reach "Saved" state in D1.
    await sleep(600);
    await waitForCondition(
      () =>
        evalFrame(
          frameCtx,
          `document.getElementById("oa-pad-status-text")?.textContent === "Saved"`,
        ),
      "auto-save to D1",
    );

    // Reload page and confirm typed content + surface restored from D1.
    iframeSessions.clear();
    frameContexts.clear();
    await cdp.send("Page.reload", { ignoreCache: true });
    frameCtx = await waitForSubframe("/a/scratchpad/frame");
    await waitForCondition(
      () =>
        evalFrame(
          frameCtx,
          `document.getElementById("oa-pad-title")?.textContent === "Morning Brainstorm"`,
        ),
      "title restored after reload",
    );
    const restoredDoc = await evalFrame(
      frameCtx,
      `({
        title: document.getElementById("oa-pad-title").textContent,
        body: document.getElementById("oa-pad-body").textContent,
        surface: document.documentElement.getAttribute("data-surface"),
        pillVisible: !document.getElementById("oa-ann-pill").hidden,
      })`,
    );
    assert.equal(restoredDoc.title, "Morning Brainstorm");
    assert.equal(
      restoredDoc.body,
      "First architecture note\nSecond critical takeaway for review",
    );
    assert.equal(restoredDoc.surface, "grid");
    assert.equal(
      restoredDoc.pillVisible,
      true,
      "Drawing pill should be visible on Blank Canvas",
    );
    console.log(
      "PASS 3/6: Typed title, body, and Grid surface auto-save to D1 and persist across reload.",
    );

    // --- TEST 4: Sketching, Eraser, Cmd+Z / Cmd+Shift+Z, and quote comment on typed text ---
    const frameRect = await evalHost(`(() => {
      const r = document.getElementById("oa-frame").getBoundingClientRect();
      return { left: r.left, top: r.top };
    })()`);

    // Hold right-click + drag to draw stroke 1 and stroke 2.
    async function drawRightClickStroke(relX, relY) {
      const sx = Math.round(frameRect.left + relX);
      const sy = Math.round(frameRect.top + relY);
      await cdp.send("Input.dispatchMouseEvent", {
        type: "mousePressed",
        x: sx,
        y: sy,
        button: "right",
        buttons: 2,
        clickCount: 1,
      });
      for (let i = 1; i <= 10; i += 1) {
        await cdp.send("Input.dispatchMouseEvent", {
          type: "mouseMoved",
          x: sx + i * 20,
          y: sy,
          button: "right",
          buttons: 2,
        });
        await sleep(15);
      }
      await cdp.send("Input.dispatchMouseEvent", {
        type: "mouseReleased",
        x: sx + 200,
        y: sy,
        button: "right",
        buttons: 0,
        clickCount: 1,
      });
      await sleep(350);
    }

    await drawRightClickStroke(240, 380);
    await drawRightClickStroke(240, 480);

    const countAfterDraw = await evalFrame(
      frameCtx,
      `document.querySelectorAll("#oa-ann-svg path[data-stroke-id]").length`,
    );
    assert.equal(countAfterDraw, 2, "Expected 2 strokes drawn on Blank Canvas");

    // Erase stroke 1 with Eraser tool.
    await evalFrame(
      frameCtx,
      `document.getElementById("oa-ann-eraser").click()`,
    );
    await sleep(100);
    const ex = Math.round(frameRect.left + 320);
    const eyTop = Math.round(frameRect.top + 350);
    await cdp.send("Input.dispatchMouseEvent", {
      type: "mousePressed",
      x: ex,
      y: eyTop,
      button: "left",
      buttons: 1,
      clickCount: 1,
    });
    for (let i = 1; i <= 6; i += 1) {
      await cdp.send("Input.dispatchMouseEvent", {
        type: "mouseMoved",
        x: ex,
        y: eyTop + i * 10,
        button: "left",
        buttons: 1,
      });
      await sleep(15);
    }
    await cdp.send("Input.dispatchMouseEvent", {
      type: "mouseReleased",
      x: ex,
      y: eyTop + 60,
      button: "left",
      buttons: 0,
      clickCount: 1,
    });
    await sleep(350);
    assert.equal(
      await evalFrame(
        frameCtx,
        `document.querySelectorAll("#oa-ann-svg path[data-stroke-id]").length`,
      ),
      1,
      "Eraser should remove intersected stroke",
    );

    // Cmd+Z restores erased stroke; Cmd+Shift+Z re-erases it; Cmd+Z restores again -> 2 strokes.
    await evalFrame(
      frameCtx,
      `document.dispatchEvent(new KeyboardEvent("keydown", { key: "z", metaKey: true, bubbles: true, cancelable: true }))`,
    );
    await sleep(400);
    assert.equal(
      await evalFrame(
        frameCtx,
        `document.querySelectorAll("#oa-ann-svg path[data-stroke-id]").length`,
      ),
      2,
      "Cmd+Z should restore erased stroke",
    );
    await evalFrame(
      frameCtx,
      `document.dispatchEvent(new KeyboardEvent("keydown", { key: "z", metaKey: true, shiftKey: true, bubbles: true, cancelable: true }))`,
    );
    await sleep(400);
    assert.equal(
      await evalFrame(
        frameCtx,
        `document.querySelectorAll("#oa-ann-svg path[data-stroke-id]").length`,
      ),
      1,
      "Cmd+Shift+Z should redo erase",
    );
    // Exit eraser mode.
    await evalFrame(
      frameCtx,
      `document.getElementById("oa-ann-eraser").click()`,
    );

    // Verify Cmd+Z stays native when focused in #oa-pad-body (does NOT undo remaining stroke!).
    await evalFrame(
      frameCtx,
      `(() => {
        const b = document.getElementById("oa-pad-body");
        b.focus();
        b.dispatchEvent(new KeyboardEvent("keydown", { key: "z", metaKey: true, bubbles: true, cancelable: true }));
      })()`,
    );
    await sleep(250);
    assert.equal(
      await evalFrame(
        frameCtx,
        `document.querySelectorAll("#oa-ann-svg path[data-stroke-id]").length`,
      ),
      1,
      "Cmd+Z while focused in body editor must NOT undo strokes",
    );

    // Highlight typed phrase in #oa-pad-body and double-right-click to add quote comment.
    const selPoint = await evalFrame(
      frameCtx,
      `(() => {
        const b = document.getElementById("oa-pad-body");
        const walker = document.createTreeWalker(b, NodeFilter.SHOW_TEXT);
        let node, idx = -1;
        while ((node = walker.nextNode())) {
          idx = node.textContent.indexOf("critical takeaway");
          if (idx !== -1) break;
        }
        const range = document.createRange();
        range.setStart(node, idx);
        range.setEnd(node, idx + "critical takeaway".length);
        const sel = window.getSelection();
        sel.removeAllRanges();
        sel.addRange(range);
        const r = range.getBoundingClientRect();
        return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
      })()`,
    );
    const qx = Math.round(frameRect.left + selPoint.x);
    const qy = Math.round(frameRect.top + selPoint.y);
    for (let click = 0; click < 2; click += 1) {
      await cdp.send("Input.dispatchMouseEvent", {
        type: "mousePressed",
        x: qx,
        y: qy,
        button: "right",
        buttons: 2,
        clickCount: 1,
      });
      await sleep(30);
      await cdp.send("Input.dispatchMouseEvent", {
        type: "mouseReleased",
        x: qx,
        y: qy,
        button: "right",
        buttons: 0,
        clickCount: 1,
      });
      await sleep(90);
    }
    await sleep(250);
    const quoteCaptured = await evalFrame(
      frameCtx,
      `document.querySelector(".oa-ann-popover .oa-ann-quote")?.textContent`,
    );
    assert.ok(
      quoteCaptured?.includes("critical takeaway"),
      `Expected quote from typed body, got: ${quoteCaptured}`,
    );
    await evalFrame(
      frameCtx,
      `(() => {
        const ta = document.querySelector(".oa-ann-popover textarea");
        ta.value = "Follow up on this note";
        document.querySelector(".oa-ann-popover .oa-ann-btn-primary").click();
      })()`,
    );
    await sleep(450);

    // Reload and verify stroke + quote comment + typed text all persist.
    iframeSessions.clear();
    frameContexts.clear();
    await cdp.send("Page.reload", { ignoreCache: true });
    frameCtx = await waitForSubframe("/a/scratchpad/frame");
    await sleep(600);
    const afterReload = await evalFrame(
      frameCtx,
      `({
        strokes: document.querySelectorAll("#oa-ann-svg path[data-stroke-id]").length,
        pins: document.querySelectorAll(".oa-ann-pin").length,
        title: document.getElementById("oa-pad-title").textContent,
      })`,
    );
    assert.equal(
      afterReload.strokes,
      1,
      "Expected 1 surviving stroke after reload",
    );
    assert.equal(
      afterReload.pins,
      1,
      "Expected 1 quote comment pin after reload",
    );
    assert.equal(afterReload.title, "Morning Brainstorm");
    console.log(
      "PASS 4/6: Sketching, Eraser, Cmd+Z/Cmd+Shift+Z, and quote comment on typed text persist across reload.",
    );

    // --- TEST 5: Clicking "+ New Blank" creates a standalone blank document ---
    iframeSessions.clear();
    frameContexts.clear();
    await evalFrame(frameCtx, `document.getElementById("oa-pad-new").click()`);
    await waitForCondition(
      () =>
        evalHost(
          `location.pathname.startsWith("/a/") && location.pathname !== "/a/scratchpad" && location.pathname !== "/a/"`,
        ),
      "navigation to new standalone blank doc",
    );
    const newPath = await evalHost(`location.pathname`);
    const newFrameCtx = await waitForSubframe(`${newPath}/frame`);
    await waitForCondition(
      () =>
        evalFrame(
          newFrameCtx,
          `document.getElementById("oa-pad-status")?.getAttribute("data-state") === "saved"`,
        ),
      "new blank doc hydrated",
    );
    await evalFrame(
      newFrameCtx,
      `(() => {
        const t = document.getElementById("oa-pad-title");
        t.textContent = "Standalone Idea";
        t.dispatchEvent(new Event("input", { bubbles: true }));
      })()`,
    );
    await sleep(600);
    await waitForCondition(
      () =>
        evalFrame(
          newFrameCtx,
          `document.getElementById("oa-pad-status-text")?.textContent === "Saved"`,
        ),
      "standalone blank doc auto-saved",
    );
    console.log(
      `PASS 5/6: + New Blank created independent blank doc (${newPath}) with D1 auto-save.`,
    );

    // Close Chrome cleanly before CLI readback.
    chrome?.cdp?.close();
    try {
      chrome?.proc?.kill("SIGTERM");
    } catch {}
    chrome = null;

    // --- TEST 6: CLI `annotations` reads back BOTH typed text and annotations ---
    const { stdout: cliOut } = await execFileAsync(
      "node",
      [CLI, "annotations", `${BASE_URL}/a/scratchpad`],
      { cwd: ROOT, env: process.env },
    );
    assert.ok(
      cliOut.includes("Morning Brainstorm"),
      `CLI output missing typed title:\n${cliOut}`,
    );
    assert.ok(
      cliOut.includes("Second critical takeaway for review"),
      `CLI output missing typed body:\n${cliOut}`,
    );
    assert.ok(
      cliOut.includes("Follow up on this note"),
      `CLI output missing quote comment:\n${cliOut}`,
    );
    assert.ok(
      cliOut.includes("Drawings (1 stroke):"),
      `CLI output missing stroke summary:\n${cliOut}`,
    );
    console.log(
      "PASS 6/6: CLI annotations readback includes typed Document text, quote comment, and drawn stroke.",
    );
    console.log("\nALL 6/6 SKETCHPAD HEADLESS CHROME E2E CHECKS PASSED!");
  } catch (err) {
    console.error("SKETCHPAD E2E FAILURE:", err);
    if (wranglerStderr) {
      console.error("wrangler stderr tail:\n", wranglerStderr.slice(-1000));
    }
    process.exitCode = 1;
  } finally {
    chrome?.cdp?.close();
    try {
      chrome?.proc?.kill("SIGTERM");
    } catch {}
    try {
      wrangler.kill("SIGTERM");
    } catch {}
    await sleep(300);
    try {
      rmSync(tmpDir, { recursive: true, force: true });
    } catch {}
  }
}

main();
