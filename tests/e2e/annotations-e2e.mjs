#!/usr/bin/env node
// Real headless Chrome E2E verification for:
// 1. Iframe clipboard-write ("Copy my choices" button inside sandboxed iframe)
// 2. Whole-doc hold-right-click drawing (including while scrolled down) + API persistence
// 3. Highlight text + double-right-click quote comment + API persistence
// 4. Reload persistence of both drawings and comment pins
// 5. CLI readback (`artifact.mjs annotations <url> --svg --render`)

import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const ROOT = resolve(fileURLToPath(import.meta.url), "../../..");
const CLI = join(ROOT, "skills/using-open-artifacts/scripts/artifact.mjs");
const PORT = Number(process.env.OA_E2E_PORT || 8791);
const ORIGIN = `http://127.0.0.1:${PORT}`;

function findChrome() {
  const candidates = [
    process.env.OPEN_ARTIFACTS_CHROME,
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
  ].filter(Boolean);
  for (const c of candidates) {
    if (existsSync(c)) return c;
  }
  throw new Error("Chrome/Chromium binary not found for E2E test");
}

async function waitForHealth(url, timeoutMs = 30000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${url}/health`);
      if (res.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`Timed out waiting for wrangler dev at ${url}`);
}

async function sleep(ms) {
  await new Promise((r) => setTimeout(r, ms));
}

class CdpClient {
  constructor(ws) {
    this.ws = ws;
    this.id = 0;
    this.pending = new Map();
    this.listeners = new Map();
    ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id && this.pending.has(msg.id)) {
        const p = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) p.reject(new Error(msg.error.message || "CDP error"));
        else p.resolve(msg.result);
      } else if (msg.method) {
        const list = this.listeners.get(msg.method);
        if (list) {
          for (const fn of list) fn(msg.params);
        }
      }
    });
  }
  on(method, fn) {
    if (!this.listeners.has(method)) this.listeners.set(method, []);
    this.listeners.get(method).push(fn);
  }
  send(method, params = {}, sessionId = undefined) {
    return new Promise((resolvePromise, rejectPromise) => {
      const id = ++this.id;
      this.pending.set(id, { resolve: resolvePromise, reject: rejectPromise });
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
  const bin = findChrome();
  const proc = spawn(
    bin,
    [
      "--headless=new",
      "--disable-gpu",
      "--use-mock-keychain",
      "--password-store=basic",
      "--no-first-run",
      "--no-default-browser-check",
      "--remote-debugging-port=0",
      "--window-size=1280,820",
      `--user-data-dir=${userDataDir}`,
      "about:blank",
    ],
    { stdio: ["ignore", "ignore", "pipe"] },
  );
  const wsUrl = await new Promise((res, rej) => {
    let buf = "";
    const timer = setTimeout(
      () => rej(new Error("Chrome startup timeout")),
      20000,
    );
    proc.stderr.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      const m = buf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
      if (m) {
        clearTimeout(timer);
        res(m[1]);
      }
    });
    proc.once("exit", (code) => {
      clearTimeout(timer);
      rej(
        new Error(
          `Chrome exited early (${code ?? "signal"}): ${buf.slice(-400)}`,
        ),
      );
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
    ws.addEventListener("error", () => rej(new Error("CDP WS failed")), {
      once: true,
    });
  });
  return { proc, cdp: new CdpClient(ws) };
}

async function main() {
  const tmpDir = mkdtempSync(join(tmpdir(), "oa-e2e-ann-"));
  const persistDir = join(tmpDir, "wrangler-state");
  const chromeProfile = join(tmpDir, "chrome-profile");

  console.log(`Starting local wrangler dev on ${ORIGIN}...`);
  const wrangler = spawn(
    join(ROOT, "node_modules/.bin/wrangler"),
    [
      "dev",
      "--ip",
      "127.0.0.1",
      "--port",
      String(PORT),
      "--persist-to",
      persistDir,
      "--local",
    ],
    { cwd: ROOT, stdio: ["ignore", "ignore", "pipe"] },
  );

  let wranglerStderr = "";
  wrangler.stderr.on("data", (d) => {
    wranglerStderr += d.toString("utf8");
  });

  let chrome = null;
  try {
    await waitForHealth(ORIGIN);
    console.log("Worker healthy. Publishing tall test artifact...");

    const htmlDoc = `<!doctype html>
<html>
<head>
<style>
  body { font-family: system-ui, sans-serif; padding: 32px; max-width: 820px; margin: 0 auto; }
  .spacer { height: 950px; background: linear-gradient(180deg, rgba(100,87,240,.06), rgba(239,68,68,.06)); border-radius: 12px; margin: 24px 0; padding: 24px; }
  button#copy-choices { padding: 10px 16px; border-radius: 8px; border: 1px solid #888; cursor: pointer; font-size: 14px; }
</style>
</head>
<body>
  <h1>Section 1: Overview</h1>
  <p>Top section intro text.</p>
  <button id="copy-choices" type="button">Copy my choices</button>
  <div id="copy-status">idle</div>
  <div class="spacer">Scrollable body region for whole-document drawing verification.</div>
  <h2 id="sec2">Section 2: Deep Dive</h2>
  <p id="quote-target">This paragraph holds the key architectural insight for review across the team.</p>
  <div style="height: 600px;">Bottom area</div>
  <script>
    document.getElementById("copy-choices").addEventListener("click", function () {
      var btn = this;
      var st = document.getElementById("copy-status");
      navigator.clipboard.writeText("Choice A + Choice B").then(
        function () { btn.textContent = "Copied!"; st.textContent = "ok"; },
        function (err) { btn.textContent = "Failed"; st.textContent = String(err); }
      );
    });
  </script>
</body>
</html>`;

    const createRes = await fetch(`${ORIGIN}/api/artifacts`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        title: "E2E Annotations Test",
        favicon: "✏️",
        format: "html",
        content: htmlDoc,
      }),
    });
    assert.equal(createRes.status, 201, "create artifact failed");
    const created = await createRes.json();
    const pageUrl = `${ORIGIN}/a/${created.id}`;
    console.log(`Created artifact ${created.id}. Launching headless Chrome...`);

    chrome = await launchChrome(chromeProfile);
    const { cdp } = chrome;

    // Sandboxed opaque-origin iframes may run as OOPIFs (separate Target session)
    // or in-process (executionContextCreated on the main session). Track both!
    const iframeSessions = new Set();
    const frameContexts = new Map();
    cdp.on("Target.attachedToTarget", ({ sessionId, targetInfo }) => {
      if (targetInfo?.type === "iframe") {
        iframeSessions.add(sessionId);
        cdp.send("Runtime.enable", {}, sessionId).catch(() => {});
      }
    });
    cdp.on("Target.detachedFromTarget", ({ sessionId }) => {
      iframeSessions.delete(sessionId);
    });
    cdp.on("Runtime.executionContextCreated", ({ context }) => {
      if (context.auxData?.isDefault && context.auxData?.frameId) {
        frameContexts.set(context.auxData.frameId, context.id);
      }
    });
    cdp.on("Runtime.executionContextsCleared", () => {
      frameContexts.clear();
    });

    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Target.setAutoAttach", {
      autoAttach: true,
      waitForDebuggerOnStart: false,
      flatten: true,
    });
    await cdp.send("Browser.grantPermissions", {
      origin: ORIGIN,
      permissions: ["clipboardReadWrite", "clipboardSanitizedWrite"],
    });

    async function waitForSubframeSession(timeoutMs = 15000) {
      const deadline = Date.now() + timeoutMs;
      while (Date.now() < deadline) {
        // 1. Check OOPIF sessions
        for (const sid of iframeSessions) {
          try {
            const ready = await cdp.send(
              "Runtime.evaluate",
              {
                expression: `Boolean(document.getElementById("oa-ann-layer") && document.getElementById("copy-choices"))`,
                returnByValue: true,
              },
              sid,
            );
            if (ready?.result?.value === true) return { sessionId: sid };
          } catch {}
        }
        // 2. Check in-process child frames
        try {
          const tree = await cdp.send("Page.getFrameTree");
          for (const child of tree.frameTree.childFrames || []) {
            const ctxId = frameContexts.get(child.frame.id);
            if (!ctxId) continue;
            const ready = await cdp.send("Runtime.evaluate", {
              contextId: ctxId,
              expression: `Boolean(document.getElementById("oa-ann-layer") && document.getElementById("copy-choices"))`,
              returnByValue: true,
            });
            if (ready?.result?.value === true) return { contextId: ctxId };
          }
        } catch {}
        await sleep(150);
      }
      const hostDiag = await evalHost(`({
        ready: document.getElementById("oa-frame")?.hasAttribute("data-ready"),
        src: document.getElementById("oa-frame")?.getAttribute("src"),
        sessions: ${iframeSessions.size},
        contexts: ${frameContexts.size}
      })`);
      throw new Error(
        `Timed out waiting for artifact iframe session: ${JSON.stringify(hostDiag)}`,
      );
    }

    async function evalFrame(handle, expression) {
      const params = {
        expression,
        returnByValue: true,
        awaitPromise: true,
        ...(handle.contextId ? { contextId: handle.contextId } : {}),
      };
      const r = await cdp.send("Runtime.evaluate", params, handle.sessionId);
      if (r.exceptionDetails) {
        throw new Error(
          `Frame eval failed: ${r.exceptionDetails.text} ${r.exceptionDetails.exception?.description ?? ""}`,
        );
      }
      return r.result?.value;
    }

    async function evalHost(expression) {
      const r = await cdp.send("Runtime.evaluate", {
        expression,
        returnByValue: true,
        awaitPromise: true,
      });
      return r.result?.value;
    }

    await cdp.send("Page.navigate", { url: pageUrl });
    let frameCtx = await waitForSubframeSession();
    await sleep(350);

    const frameRect = await evalHost(`(() => {
      const r = document.getElementById("oa-frame").getBoundingClientRect();
      return { left: r.left, top: r.top, width: r.width, height: r.height };
    })()`);

    // --- TEST 1: Iframe clipboard-write ("Copy my choices") ---
    const btnPos = await evalFrame(
      frameCtx,
      `(() => {
        const r = document.getElementById("copy-choices").getBoundingClientRect();
        return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
      })()`,
    );
    const clickX = Math.round(frameRect.left + btnPos.x);
    const clickY = Math.round(frameRect.top + btnPos.y);
    await cdp.send("Input.dispatchMouseEvent", {
      type: "mousePressed",
      x: clickX,
      y: clickY,
      button: "left",
      clickCount: 1,
    });
    await cdp.send("Input.dispatchMouseEvent", {
      type: "mouseReleased",
      x: clickX,
      y: clickY,
      button: "left",
      clickCount: 1,
    });
    await sleep(300);
    const copyResult = await evalFrame(
      frameCtx,
      `({ btn: document.getElementById("copy-choices").textContent, status: document.getElementById("copy-status").textContent })`,
    );
    assert.equal(
      copyResult.btn,
      "Copied!",
      `Copy my choices button failed inside sandboxed iframe: ${JSON.stringify(copyResult)}`,
    );
    console.log(
      "PASS 1/7: Copy my choices button works inside sandboxed iframe.",
    );

    // --- TEST 2: Whole-doc Hold-Right-Click + Drag to Draw (scrolled down!) ---
    await evalFrame(
      frameCtx,
      `(() => { document.getElementById("sec2").scrollIntoView({ behavior: "instant", block: "start" }); window.scrollBy(0, -40); })()`,
    );
    await sleep(200);
    const scrollAfter = await evalFrame(frameCtx, "window.scrollY");
    assert.ok(
      scrollAfter > 700,
      `Expected scrolled iframe (scrollY=${scrollAfter})`,
    );

    const drawStartX = Math.round(frameRect.left + 220);
    const drawStartY = Math.round(frameRect.top + 220);
    await cdp.send("Input.dispatchMouseEvent", {
      type: "mousePressed",
      x: drawStartX,
      y: drawStartY,
      button: "right",
      buttons: 2,
      clickCount: 1,
    });
    for (let step = 1; step <= 12; step += 1) {
      await cdp.send("Input.dispatchMouseEvent", {
        type: "mouseMoved",
        x: drawStartX + step * 18,
        y: drawStartY + Math.round(Math.sin(step / 2) * 28) + step * 6,
        button: "right",
        buttons: 2,
      });
      await sleep(15);
    }
    await cdp.send("Input.dispatchMouseEvent", {
      type: "mouseReleased",
      x: drawStartX + 12 * 18,
      y: drawStartY + 12 * 6,
      button: "right",
      buttons: 0,
      clickCount: 1,
    });
    await sleep(500);

    const strokeDom = await evalFrame(
      frameCtx,
      `({
        count: document.querySelectorAll("#oa-ann-svg path[data-stroke-id]").length,
        pillVisible: !document.getElementById("oa-ann-pill").hidden,
        hasSvgBtn: Array.from(document.querySelectorAll("#oa-ann-pill button")).some((b) => b.textContent.trim() === "SVG"),
        hasEraserBtn: Boolean(document.getElementById("oa-ann-eraser")),
        hasUndoBtn: Boolean(document.getElementById("oa-ann-undo")),
        hasRedoBtn: Boolean(document.getElementById("oa-ann-redo")),
      })`,
    );
    assert.equal(
      strokeDom.count,
      1,
      "Expected 1 rendered stroke path in #oa-ann-svg",
    );
    assert.equal(
      strokeDom.pillVisible,
      true,
      "Expected floating annotation pill to appear",
    );
    assert.equal(
      strokeDom.hasSvgBtn,
      false,
      "Expected no SVG button cluttering the floating pill",
    );
    assert.equal(
      strokeDom.hasEraserBtn,
      true,
      "Expected Eraser button in pill",
    );
    assert.equal(strokeDom.hasUndoBtn, true, "Expected Undo button in pill");
    assert.equal(strokeDom.hasRedoBtn, true, "Expected Redo button in pill");

    const afterStrokeApi = await (
      await fetch(`${ORIGIN}/api/artifacts/${created.id}/annotations`)
    ).json();
    assert.equal(
      afterStrokeApi.strokes.length,
      1,
      "Expected 1 persisted stroke in API",
    );
    assert.ok(
      afterStrokeApi.strokes[0].bbox.y > 700,
      `Expected document-relative Y > 700 when scrolled, got ${afterStrokeApi.strokes[0].bbox.y}`,
    );
    assert.equal(
      afterStrokeApi.strokes[0].section,
      "Section 2: Deep Dive",
      `Expected nearest section heading, got "${afterStrokeApi.strokes[0].section}"`,
    );
    console.log(
      "PASS 2/7: Whole-doc hold-right-click draw works while scrolled, persists via API, and toolbar has Eraser/Undo/Redo with no SVG button.",
    );

    // --- TEST 3: Cmd+Z Undo & Cmd+Shift+Z Redo (synced to API) ---
    // Draw a second horizontal stroke slightly below the first stroke
    const draw2StartX = Math.round(frameRect.left + 220);
    const draw2StartY = Math.round(frameRect.top + 360);
    await cdp.send("Input.dispatchMouseEvent", {
      type: "mousePressed",
      x: draw2StartX,
      y: draw2StartY,
      button: "right",
      buttons: 2,
      clickCount: 1,
    });
    for (let step = 1; step <= 10; step += 1) {
      await cdp.send("Input.dispatchMouseEvent", {
        type: "mouseMoved",
        x: draw2StartX + step * 20,
        y: draw2StartY,
        button: "right",
        buttons: 2,
      });
      await sleep(12);
    }
    await cdp.send("Input.dispatchMouseEvent", {
      type: "mouseReleased",
      x: draw2StartX + 200,
      y: draw2StartY,
      button: "right",
      buttons: 0,
      clickCount: 1,
    });
    await sleep(450);

    assert.equal(
      await evalFrame(
        frameCtx,
        `document.querySelectorAll("#oa-ann-svg path[data-stroke-id]").length`,
      ),
      2,
      "Expected 2 strokes after second draw",
    );

    // Dispatch Cmd+Z (Meta = 4 in CDP modifiers)
    await cdp.send("Input.dispatchKeyEvent", {
      type: "keyDown",
      modifiers: 4,
      key: "z",
      code: "KeyZ",
      windowsVirtualKeyCode: 90,
      nativeVirtualKeyCode: 90,
    });
    await cdp.send("Input.dispatchKeyEvent", {
      type: "keyUp",
      modifiers: 4,
      key: "z",
      code: "KeyZ",
      windowsVirtualKeyCode: 90,
      nativeVirtualKeyCode: 90,
    });
    await sleep(500);

    assert.equal(
      await evalFrame(
        frameCtx,
        `document.querySelectorAll("#oa-ann-svg path[data-stroke-id]").length`,
      ),
      1,
      "Expected 1 stroke after Cmd+Z undo",
    );
    const afterUndoApi = await (
      await fetch(`${ORIGIN}/api/artifacts/${created.id}/annotations`)
    ).json();
    assert.equal(
      afterUndoApi.strokes.length,
      1,
      "Expected API to persist Cmd+Z undo (1 stroke)",
    );

    // Dispatch Cmd+Shift+Z (Meta=4 | Shift=8 -> modifiers: 12)
    await cdp.send("Input.dispatchKeyEvent", {
      type: "keyDown",
      modifiers: 12,
      key: "z",
      code: "KeyZ",
      windowsVirtualKeyCode: 90,
      nativeVirtualKeyCode: 90,
    });
    await cdp.send("Input.dispatchKeyEvent", {
      type: "keyUp",
      modifiers: 12,
      key: "z",
      code: "KeyZ",
      windowsVirtualKeyCode: 90,
      nativeVirtualKeyCode: 90,
    });
    await sleep(500);

    assert.equal(
      await evalFrame(
        frameCtx,
        `document.querySelectorAll("#oa-ann-svg path[data-stroke-id]").length`,
      ),
      2,
      "Expected 2 strokes after Cmd+Shift+Z redo",
    );
    const afterRedoApi = await (
      await fetch(`${ORIGIN}/api/artifacts/${created.id}/annotations`)
    ).json();
    assert.equal(
      afterRedoApi.strokes.length,
      2,
      "Expected API to persist Cmd+Shift+Z redo (2 strokes)",
    );
    console.log(
      "PASS 3/7: Cmd+Z undo and Cmd+Shift+Z redo work and sync with /api/artifacts/:id/annotations.",
    );

    // --- TEST 4: Eraser tool drags over stroke, undoes cleanly, and color swatch switches back to Draw ---
    await evalFrame(
      frameCtx,
      `document.getElementById("oa-ann-eraser").click()`,
    );
    await sleep(100);
    const eraserOn = await evalFrame(
      frameCtx,
      `({
        pressed: document.getElementById("oa-ann-eraser").getAttribute("aria-pressed"),
        hasClass: document.documentElement.classList.contains("oa-ann-eraser-mode"),
      })`,
    );
    assert.equal(eraserOn.pressed, "true", "Expected Eraser aria-pressed=true");
    assert.equal(eraserOn.hasClass, true, "Expected oa-ann-eraser-mode class");

    // Left-drag vertically right across Stroke 2 at x = draw2StartX + 100, y = draw2StartY - 30 -> + 30
    const eraseX = draw2StartX + 100;
    await cdp.send("Input.dispatchMouseEvent", {
      type: "mousePressed",
      x: eraseX,
      y: draw2StartY - 30,
      button: "left",
      buttons: 1,
      clickCount: 1,
    });
    for (let step = 1; step <= 6; step += 1) {
      await cdp.send("Input.dispatchMouseEvent", {
        type: "mouseMoved",
        x: eraseX,
        y: draw2StartY - 30 + step * 10,
        button: "left",
        buttons: 1,
      });
      await sleep(12);
    }
    await cdp.send("Input.dispatchMouseEvent", {
      type: "mouseReleased",
      x: eraseX,
      y: draw2StartY + 30,
      button: "left",
      buttons: 0,
      clickCount: 1,
    });
    await sleep(500);

    assert.equal(
      await evalFrame(
        frameCtx,
        `document.querySelectorAll("#oa-ann-svg path[data-stroke-id]").length`,
      ),
      1,
      "Expected Eraser drag to remove intersected stroke (1 remaining)",
    );
    const afterEraseApi = await (
      await fetch(`${ORIGIN}/api/artifacts/${created.id}/annotations`)
    ).json();
    assert.equal(
      afterEraseApi.strokes.length,
      1,
      "Expected API to delete erased stroke (1 remaining)",
    );

    // Undo the erase via Cmd+Z -> brings Stroke 2 back!
    await cdp.send("Input.dispatchKeyEvent", {
      type: "keyDown",
      modifiers: 4,
      key: "z",
      code: "KeyZ",
      windowsVirtualKeyCode: 90,
      nativeVirtualKeyCode: 90,
    });
    await cdp.send("Input.dispatchKeyEvent", {
      type: "keyUp",
      modifiers: 4,
      key: "z",
      code: "KeyZ",
      windowsVirtualKeyCode: 90,
      nativeVirtualKeyCode: 90,
    });
    await sleep(500);

    assert.equal(
      await evalFrame(
        frameCtx,
        `document.querySelectorAll("#oa-ann-svg path[data-stroke-id]").length`,
      ),
      2,
      "Expected Cmd+Z to restore erased stroke (2 strokes)",
    );
    const afterEraseUndoApi = await (
      await fetch(`${ORIGIN}/api/artifacts/${created.id}/annotations`)
    ).json();
    assert.equal(
      afterEraseUndoApi.strokes.length,
      2,
      "Expected API to restore erased stroke after Cmd+Z (2 strokes)",
    );

    // Clicking an ink color swatch switches seamlessly from Eraser back to Draw mode
    await evalFrame(
      frameCtx,
      `document.querySelector('#oa-ann-pill .oa-ann-swatch[data-color="#3b82f6"]').click()`,
    );
    await sleep(100);
    const afterColorSwitch = await evalFrame(
      frameCtx,
      `({
        eraserMode: document.documentElement.classList.contains("oa-ann-eraser-mode"),
        penMode: document.documentElement.classList.contains("oa-ann-pen-mode"),
      })`,
    );
    assert.equal(
      afterColorSwitch.eraserMode,
      false,
      "Expected clicking color dot to exit Eraser mode",
    );
    assert.equal(
      afterColorSwitch.penMode,
      true,
      "Expected clicking color dot from Eraser to enter Draw mode",
    );
    // Exit Draw mode cleanly so text selection works normally for Test 5
    await evalFrame(frameCtx, `document.getElementById("oa-ann-draw").click()`);
    await sleep(100);
    console.log(
      "PASS 4/7: Eraser removes intersected strokes, Cmd+Z restores erased stroke, and color swatch switches seamlessly back to Draw mode.",
    );

    // --- TEST 5: Highlight Text -> NO legacy Comment bubble; Double Right-Click -> New Quote Comment ---
    const quotePos = await evalFrame(
      frameCtx,
      `(() => {
        const p = document.getElementById("quote-target");
        const textNode = p.firstChild;
        const target = "key architectural insight";
        const idx = textNode.textContent.indexOf(target);
        const r = document.createRange();
        r.setStart(textNode, idx);
        r.setEnd(textNode, idx + target.length);
        const sel = window.getSelection();
        sel.removeAllRanges();
        sel.addRange(r);
        p.dispatchEvent(new MouseEvent("mouseup", { bubbles: true, button: 0 }));
        const rect = r.getBoundingClientRect();
        return { x: rect.left + rect.width / 2, y: rect.top + rect.height / 2 };
      })()`,
    );
    await sleep(120);

    const legacyUi = await evalFrame(
      frameCtx,
      `({
        hasLegacyChip: Boolean(document.querySelector(".oa-cm-sel")),
        hasLegacyPin: Boolean(document.querySelector(".oa-cm-pin")),
      })`,
    );
    const hostLegacyUi = await evalHost(`({
      hasDrawer: Boolean(document.getElementById("oa-cm-drawer")),
      hasToggle: Boolean(document.querySelector(".oa-cm-toggle")),
      hasCompose: Boolean(document.getElementById("oa-cm-compose")),
      hasNameInput: Boolean(document.querySelector('input[placeholder*="Your name"]')),
    })`);
    assert.equal(
      legacyUi.hasLegacyChip,
      false,
      "Selecting text must NOT pop up the legacy Comment chip",
    );
    assert.equal(
      legacyUi.hasLegacyPin,
      false,
      "Legacy comment pin must not exist",
    );
    assert.equal(
      hostLegacyUi.hasDrawer,
      false,
      "Legacy comment drawer must not exist",
    );
    assert.equal(
      hostLegacyUi.hasToggle,
      false,
      "Legacy comment header button must not exist",
    );
    assert.equal(
      hostLegacyUi.hasCompose,
      false,
      "Legacy comment composer must not exist",
    );
    assert.equal(
      hostLegacyUi.hasNameInput,
      false,
      'Legacy "Your name (optional)" input must not exist',
    );
    const qx = Math.round(frameRect.left + quotePos.x);
    const qy = Math.round(frameRect.top + quotePos.y);

    // Double right-click (2 rapid right-clicks within ~80ms)
    for (let click = 1; click <= 2; click += 1) {
      await cdp.send("Input.dispatchMouseEvent", {
        type: "mousePressed",
        x: qx,
        y: qy,
        button: "right",
        buttons: 2,
        clickCount: click,
      });
      await sleep(25);
      await cdp.send("Input.dispatchMouseEvent", {
        type: "mouseReleased",
        x: qx,
        y: qy,
        button: "right",
        buttons: 0,
        clickCount: click,
      });
      if (click === 1) await sleep(80);
    }
    await sleep(250);

    const composeInfo = await evalFrame(
      frameCtx,
      `(() => {
        const pop = document.querySelector('.oa-ann-popover[data-mode="compose"]');
        if (!pop) return null;
        return {
          quote: pop.querySelector(".oa-ann-quote")?.textContent || "",
          hasInput: Boolean(pop.querySelector(".oa-ann-input")),
        };
      })()`,
    );
    assert.ok(
      composeInfo,
      "Expected compose popover to open on double right-click",
    );
    assert.ok(
      composeInfo.quote.includes("key architectural insight"),
      `Expected quoted text in popover, got: ${composeInfo.quote}`,
    );

    // Ensure Cmd+Z while focused inside the quote comment textarea does NOT undo drawn strokes
    await evalFrame(
      frameCtx,
      `(() => {
        const pop = document.querySelector('.oa-ann-popover[data-mode="compose"]');
        const ta = pop.querySelector(".oa-ann-input");
        ta.focus();
      })()`,
    );
    await cdp.send("Input.dispatchKeyEvent", {
      type: "keyDown",
      modifiers: 4,
      key: "z",
      code: "KeyZ",
      windowsVirtualKeyCode: 90,
      nativeVirtualKeyCode: 90,
    });
    await cdp.send("Input.dispatchKeyEvent", {
      type: "keyUp",
      modifiers: 4,
      key: "z",
      code: "KeyZ",
      windowsVirtualKeyCode: 90,
      nativeVirtualKeyCode: 90,
    });
    await sleep(150);
    assert.equal(
      await evalFrame(
        frameCtx,
        `document.querySelectorAll("#oa-ann-svg path[data-stroke-id]").length`,
      ),
      2,
      "Expected Cmd+Z inside comment textarea NOT to undo drawn strokes",
    );

    // Enter comment and click Save
    await evalFrame(
      frameCtx,
      `(() => {
        const pop = document.querySelector('.oa-ann-popover[data-mode="compose"]');
        const ta = pop.querySelector(".oa-ann-input");
        ta.value = "Please double-check latency numbers here";
        ta.dispatchEvent(new Event("input", { bubbles: true }));
        pop.querySelector(".oa-ann-btn-primary").click();
      })()`,
    );
    await sleep(500);

    const pinCount = await evalFrame(
      frameCtx,
      `document.querySelectorAll(".oa-ann-pin").length`,
    );
    assert.equal(pinCount, 1, "Expected 1 comment pin rendered after saving");

    const afterCommentApi = await (
      await fetch(`${ORIGIN}/api/artifacts/${created.id}/annotations`)
    ).json();
    assert.equal(
      afterCommentApi.comments.length,
      1,
      "Expected 1 persisted comment in API",
    );
    assert.equal(
      afterCommentApi.comments[0].quote,
      "key architectural insight",
    );
    assert.equal(
      afterCommentApi.comments[0].text,
      "Please double-check latency numbers here",
    );
    assert.equal(afterCommentApi.comments[0].section, "Section 2: Deep Dive");
    console.log(
      "PASS 5/7: Double right-click on highlighted text captures quote, Cmd+Z stays native in textarea, and comment persists.",
    );

    // --- TEST 6: Page Reload Persistence ---
    iframeSessions.clear();
    frameContexts.clear();
    await cdp.send("Page.reload", { ignoreCache: true });
    frameCtx = await waitForSubframeSession();
    await sleep(600);

    const restored = await evalFrame(
      frameCtx,
      `({
        strokes: document.querySelectorAll("#oa-ann-svg path[data-stroke-id]").length,
        pins: document.querySelectorAll(".oa-ann-pin").length
      })`,
    );
    assert.equal(
      restored.strokes,
      2,
      "Expected 2 strokes restored after reload",
    );
    assert.equal(
      restored.pins,
      1,
      "Expected comment pin restored after reload",
    );

    // Click pin to verify view card shows quote + comment text
    const viewCard = await evalFrame(
      frameCtx,
      `(() => {
        document.querySelector(".oa-ann-pin").click();
        const pop = document.querySelector('.oa-ann-popover[data-mode="view"]');
        return pop ? { quote: pop.querySelector(".oa-ann-quote")?.textContent, text: pop.querySelector(".oa-ann-text")?.textContent } : null;
      })()`,
    );
    assert.ok(viewCard?.quote?.includes("key architectural insight"));
    assert.equal(viewCard?.text, "Please double-check latency numbers here");
    console.log(
      "PASS 6/7: Both strokes and comment pin persist and reopen cleanly after reload.",
    );

    // Close the interactive Chrome instance cleanly before CLI --render launches its own.
    chrome?.cdp?.close();
    try {
      chrome?.proc?.kill("SIGTERM");
    } catch {}
    chrome = null;

    // --- TEST 7: CLI readback + --svg + --render PNG ---
    const svgOut = join(tmpDir, "overlay.svg");
    const pngOut = join(tmpDir, "annotated.png");
    const { stdout: cliOut } = await execFileAsync(
      "node",
      [CLI, "annotations", pageUrl, "--svg", svgOut, "--render", pngOut],
      { cwd: ROOT, env: process.env },
    );
    assert.ok(
      cliOut.includes("key architectural insight"),
      "CLI output missing quote",
    );
    assert.ok(
      cliOut.includes("Please double-check latency numbers here"),
      "CLI output missing comment text",
    );
    assert.ok(
      cliOut.includes("Section 2: Deep Dive"),
      "CLI output missing section heading",
    );
    assert.ok(
      cliOut.includes("Drawings (2 strokes):"),
      "CLI output missing stroke summary",
    );

    const svgBytes = readFileSync(svgOut, "utf8");
    assert.ok(svgBytes.startsWith("<svg "), "Exported SVG invalid");
    assert.ok(
      svgBytes.includes("data-stroke-id"),
      "Exported SVG missing stroke",
    );

    const pngBytes = readFileSync(pngOut);
    assert.equal(pngBytes[0], 0x89, "Rendered PNG invalid magic byte 0");
    assert.equal(pngBytes[1], 0x50, "Rendered PNG invalid magic byte 1");
    assert.equal(pngBytes[2], 0x4e, "Rendered PNG invalid magic byte 2");
    assert.equal(pngBytes[3], 0x47, "Rendered PNG invalid magic byte 3");
    console.log(
      `PASS 7/7: CLI readback + SVG (${svgBytes.length}B) + PNG (${pngBytes.length}B) verified.`,
    );
    console.log("\nALL 7/7 HEADLESS CHROME E2E CHECKS PASSED!");
  } catch (err) {
    console.error("E2E FAILURE:", err);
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
