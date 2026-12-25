#!/usr/bin/env node
// Headless Chrome E2E verification for the phone-first Open Artifacts draw bar:
// 1. Verifies 0 console errors & 0px horizontal overflow across 375x667, 390x844,
//    402x874, and 1280x800 (light & dark) on both a standard artifact and /a/scratchpad.
// 2. Verifies the floating draw dock stays within viewport bounds with thumb-friendly
//    tap targets on phones while desktop keeps its classic single-row pill intact.
// 3. Verifies desktop-only right-click hint text is hidden on touch phone viewports
//    and preserved on desktop.
// 4. Verifies single-finger touch drawing (color + stroke size + undo/redo + clear
//    confirm state without overflow) locks scroll while active and restores normal
//    scrolling cleanly when Done is tapped.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const WRANGLER_BIN = join(ROOT, "node_modules/.bin/wrangler");
const PORT = Number(process.env.OA_E2E_PORT || 8795);
const ORIGIN = `http://127.0.0.1:${PORT}`;
const SHOTS_DIR = process.env.OA_SHOTS_DIR || "";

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

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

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
        const list = this.listeners.get(msg.method) ?? [];
        for (const fn of list) fn(msg.params, msg.sessionId);
      }
    });
  }
  on(method, fn) {
    if (!this.listeners.has(method)) this.listeners.set(method, []);
    this.listeners.get(method).push(fn);
  }
  send(method, params = {}, sessionId = undefined) {
    return new Promise((res, rej) => {
      const id = ++this.id;
      this.pending.set(id, { resolve: res, reject: rej });
      this.ws.send(
        JSON.stringify(
          sessionId
            ? { id, method, params, sessionId }
            : { id, method, params },
        ),
      );
    });
  }
  close() {
    try {
      this.ws.close();
    } catch {}
  }
}

async function launchChrome(userDataDir) {
  const proc = spawn(
    findChrome(),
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
      rej(new Error(`Chrome exited early (${code}): ${buf.slice(-400)}`));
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
  if (SHOTS_DIR) mkdirSync(SHOTS_DIR, { recursive: true });
  const tmpDir = mkdtempSync(join(tmpdir(), "oa-e2e-phone-draw-"));
  const persistDir = join(tmpDir, "wrangler");
  const chromeDir = join(tmpDir, "chrome");

  console.log(`Starting local wrangler dev on ${ORIGIN}...`);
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
    ],
    { cwd: ROOT, stdio: ["ignore", "ignore", "pipe"] },
  );

  let chrome = null;
  try {
    await waitForHealth(ORIGIN);

    const artRes = await fetch(`${ORIGIN}/api/artifacts`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        title: "Q3 Product Architecture Notes",
        favicon: "📐",
        format: "html",
        content: `<main style="max-width:680px;margin:0 auto;padding:24px 18px 160px;">
          <h1 style="margin:0 0 12px;font-size:26px;line-height:1.2">Q3 Architecture Overview</h1>
          <p style="margin:0 0 16px;color:var(--oa-muted)">Evaluating mobile annotation ergonomics across narrow phone viewports and desktop monitors.</p>
          <section style="padding:16px;border:1px solid var(--oa-border);border-radius:12px;background:var(--oa-surface);margin-bottom:16px">
            <h2 style="margin:0 0 8px;font-size:17px">Key Requirements</h2>
            <ul style="margin:0;padding-left:18px;line-height:1.7">
              <li>Zero horizontal overflow from 375px to 402px</li>
              <li>Clear thumb-friendly tap targets above iOS home indicator</li>
              <li>Single-finger drawing without page scroll interference</li>
            </ul>
          </section>
          <p style="line-height:1.7">Scrollable artifact content for touch-action verification and clean visual polish across light and dark modes.</p>
          <div style="height:900px"></div>
        </main>`,
      }),
    });
    assert.equal(artRes.status, 201, "create artifact failed");
    const art = await artRes.json();

    chrome = await launchChrome(chromeDir);
    const { cdp } = chrome;
    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Target.setAutoAttach", {
      autoAttach: true,
      waitForDebuggerOnStart: false,
      flatten: true,
    });

    const consoleErrors = [];
    cdp.on("Runtime.consoleAPICalled", (p) => {
      if (p.type === "error") {
        consoleErrors.push(
          p.args?.map((a) => a.value || a.description).join(" ") || "error",
        );
      }
    });
    cdp.on("Runtime.exceptionThrown", (p) => {
      consoleErrors.push(p.exceptionDetails?.text || "exception");
    });

    const iframeSessions = new Set();
    const frameContexts = new Map();
    cdp.on("Target.attachedToTarget", async ({ sessionId, targetInfo }) => {
      if (targetInfo?.type === "iframe") {
        iframeSessions.add(sessionId);
        await cdp.send("Runtime.enable", {}, sessionId).catch(() => {});
      }
    });
    cdp.on("Target.detachedFromTarget", ({ sessionId }) => {
      iframeSessions.delete(sessionId);
    });
    cdp.on("Runtime.executionContextCreated", ({ context }, sessionId) => {
      if (
        !sessionId &&
        context.auxData?.isDefault &&
        context.auxData?.frameId
      ) {
        frameContexts.set(context.auxData.frameId, context.id);
      }
    });

    async function findFrameHandle(timeoutMs = 10000) {
      const deadline = Date.now() + timeoutMs;
      while (Date.now() < deadline) {
        for (const sid of iframeSessions) {
          try {
            const r = await cdp.send(
              "Runtime.evaluate",
              {
                expression: "Boolean(document.getElementById('oa-ann-pill'))",
                returnByValue: true,
              },
              sid,
            );
            if (r.result?.value) return { sessionId: sid };
          } catch {}
        }
        for (const [, cid] of frameContexts) {
          try {
            const r = await cdp.send("Runtime.evaluate", {
              expression: "Boolean(document.getElementById('oa-ann-pill'))",
              contextId: cid,
              returnByValue: true,
            });
            if (r.result?.value) return { contextId: cid };
          } catch {}
        }
        await sleep(120);
      }
      throw new Error("Timed out waiting for artifact iframe");
    }

    async function evalHost(expression) {
      const r = await cdp.send("Runtime.evaluate", {
        expression,
        returnByValue: true,
        awaitPromise: true,
      });
      if (r.exceptionDetails) throw new Error(r.exceptionDetails.text);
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
      if (r.exceptionDetails) throw new Error(r.exceptionDetails.text);
      return r.result?.value;
    }

    async function setViewport({ w, h, mobile, theme }) {
      await cdp.send("Emulation.setDeviceMetricsOverride", {
        width: w,
        height: h,
        deviceScaleFactor: mobile ? 2 : 1,
        mobile,
      });
      await cdp.send(
        "Emulation.setTouchEmulationEnabled",
        mobile ? { enabled: true, maxTouchPoints: 5 } : { enabled: false },
      );
      await cdp.send(
        "Emulation.setEmitTouchEventsForMouse",
        mobile
          ? { enabled: true, configuration: "mobile" }
          : { enabled: false, configuration: "desktop" },
      );
      await cdp.send("Emulation.setEmulatedMedia", {
        features: [{ name: "prefers-color-scheme", value: theme }],
      });
    }

    async function saveShot(name) {
      if (!SHOTS_DIR) return;
      const shot = await cdp.send("Page.captureScreenshot", { format: "png" });
      writeFileSync(
        join(SHOTS_DIR, `${name}.png`),
        Buffer.from(shot.data, "base64"),
      );
    }

    // --- PART 1: Touch drawing, stroke size, undo/redo, clear armed, and scroll restore on iPhone 17 (402x874) ---
    await setViewport({ w: 402, h: 874, mobile: true, theme: "light" });
    await cdp.send("Page.navigate", { url: `${ORIGIN}/a/${art.id}` });
    await sleep(800);
    let fh = await findFrameHandle();
    await evalHost(
      `localStorage.setItem("oa-theme","light");document.documentElement.dataset.theme="light"`,
    );
    await evalFrame(fh, `document.documentElement.dataset.theme="light"`);
    await sleep(200);

    // A page with no drawings: the pill is [hidden] + data-empty="true", does not
    // render and takes no touches.
    const idleState = await evalFrame(
      fh,
      `(() => {
        const pill = document.getElementById("oa-ann-pill");
        const at = document.elementFromPoint(innerWidth / 2, innerHeight - 30);
        return {
          hidden: pill.hidden,
          empty: pill.getAttribute("data-empty"),
          display: getComputedStyle(pill).display,
          hit: pill.contains(at),
          sw: document.documentElement.scrollWidth,
          cw: document.documentElement.clientWidth,
        };
      })()`,
    );
    assert.equal(idleState.hidden, true, "Empty page hides the pill");
    assert.equal(idleState.empty, "true");
    assert.equal(idleState.display, "none", "[hidden] pill must not render");
    assert.equal(idleState.hit, false, "Hidden pill takes no touches");
    assert.equal(idleState.sw, idleState.cw, "0px horizontal overflow");
    console.log(`idle pill computed display: ${idleState.display}`);
    await saveShot("phone-402x874-idle-light");

    // Start drawing on purpose from the header's More menu.
    const menu = await evalHost(`(() => {
      document.getElementById("oa-header-more").click();
      const b = document.getElementById("oa-header-draw");
      const r = b.getBoundingClientRect();
      return { display: getComputedStyle(b).display, height: Math.round(r.height) };
    })()`);
    assert.notEqual(menu.display, "none", "Phone More menu offers Draw");
    assert.ok(menu.height >= 44, `Draw row is a thumb target (${menu.height})`);
    await saveShot("phone-402x874-menu-light");
    await evalHost(`document.getElementById("oa-header-draw").click()`);
    await sleep(200);
    assert.equal(
      await evalFrame(
        fh,
        `getComputedStyle(document.getElementById("oa-ann-pill")).display !== "none" && document.documentElement.classList.contains("oa-ann-pen-mode")`,
      ),
      true,
      "Header Draw opens draw mode",
    );

    // Done on a still-empty page puts the pill away again.
    await evalFrame(fh, `document.getElementById("oa-ann-done").click()`);
    await sleep(150);
    assert.equal(
      await evalFrame(
        fh,
        `getComputedStyle(document.getElementById("oa-ann-pill")).display`,
      ),
      "none",
    );

    // Re-enter Draw, pick Blue (#3b82f6) and Bold (6px), then draw with single-finger touch!
    await evalFrame(fh, `document.getElementById("oa-ann-draw").click()`);
    await evalFrame(
      fh,
      `document.querySelector('#oa-ann-pill .oa-ann-swatch[data-color="#3b82f6"]').click()`,
    );
    await evalFrame(
      fh,
      `document.querySelector('#oa-ann-pill .oa-ann-size[data-width="6"]').click()`,
    );
    await sleep(150);

    const frameRect = await evalHost(`(() => {
      const r = document.getElementById("oa-frame").getBoundingClientRect();
      return { left: r.left, top: r.top, width: r.width, height: r.height };
    })()`);

    const touchState = await evalFrame(
      fh,
      `({
        penMode: document.documentElement.classList.contains("oa-ann-pen-mode"),
        touchActionHtml: getComputedStyle(document.documentElement).touchAction,
        touchActionBody: getComputedStyle(document.body).touchAction,
        overscroll: getComputedStyle(document.documentElement).overscrollBehavior,
      })`,
    );
    assert.equal(touchState.penMode, true);
    assert.equal(touchState.touchActionHtml, "none");
    assert.equal(touchState.touchActionBody, "none");
    assert.equal(touchState.overscroll, "none");

    // Dispatch real touchStart -> touchMove -> touchEnd drag inside frame
    const sx = Math.round(frameRect.left + 60);
    const sy = Math.round(frameRect.top + 380);
    await cdp.send("Input.dispatchTouchEvent", {
      type: "touchStart",
      touchPoints: [{ x: sx, y: sy, id: 1 }],
    });
    for (let i = 1; i <= 10; i += 1) {
      await cdp.send("Input.dispatchTouchEvent", {
        type: "touchMove",
        touchPoints: [
          {
            x: sx + i * 22,
            y: sy + Math.round(Math.sin(i / 2) * 18) + i * 5,
            id: 1,
          },
        ],
      });
      await sleep(16);
    }
    await cdp.send("Input.dispatchTouchEvent", {
      type: "touchEnd",
      touchPoints: [],
    });
    await sleep(450);

    const afterTouchDraw = await evalFrame(
      fh,
      `(() => {
        const paths = Array.from(document.querySelectorAll("#oa-ann-svg path[data-stroke-id]"));
        const last = paths[paths.length - 1];
        const clearBtn = document.getElementById("oa-ann-clear");
        return {
          count: paths.length,
          color: last ? last.getAttribute("stroke") : null,
          width: last ? last.getAttribute("stroke-width") : null,
          scrollY: window.scrollY,
          clearVisible: clearBtn ? !clearBtn.hidden : false,
        };
      })()`,
    );
    assert.equal(afterTouchDraw.count, 1, "Touch drag should draw 1 stroke");
    assert.equal(
      afterTouchDraw.color,
      "#3b82f6",
      "Stroke should use selected blue swatch",
    );
    assert.equal(
      afterTouchDraw.width,
      "6",
      "Stroke should use selected Bold width (6)",
    );
    assert.equal(
      afterTouchDraw.scrollY,
      0,
      "Page must not scroll while touch-drawing",
    );
    assert.equal(
      afterTouchDraw.clearVisible,
      true,
      "Clear button appears for own stroke",
    );
    await saveShot("phone-402x874-active-drawn-light");

    // Arm Clear ("Clear?") and verify zero overflow even at 375x667!
    await evalFrame(fh, `document.getElementById("oa-ann-clear").click()`);
    await sleep(100);
    const armedMetrics = await evalFrame(
      fh,
      `(() => {
        const pill = document.getElementById("oa-ann-pill");
        const r = pill.getBoundingClientRect();
        return {
          armed: document.getElementById("oa-ann-clear").getAttribute("data-armed"),
          pillScrollW: pill.scrollWidth,
          pillClientW: pill.clientWidth,
          left: Math.round(r.left),
          right: Math.round(r.right),
          cw: document.documentElement.clientWidth,
          sw: document.documentElement.scrollWidth,
        };
      })()`,
    );
    assert.equal(armedMetrics.armed, "true");
    assert.ok(
      armedMetrics.pillScrollW <= armedMetrics.pillClientW,
      "Armed Clear? must not overflow dock",
    );
    assert.equal(
      armedMetrics.sw,
      armedMetrics.cw,
      "Zero horizontal overflow with armed Clear?",
    );

    // Test Undo -> Redo buttons on phone
    await evalFrame(fh, `document.getElementById("oa-ann-undo").click()`);
    await sleep(250);
    assert.equal(
      await evalFrame(
        fh,
        `document.querySelectorAll("#oa-ann-svg path[data-stroke-id]").length`,
      ),
      0,
      "Undo removes stroke",
    );
    await evalFrame(fh, `document.getElementById("oa-ann-redo").click()`);
    await sleep(250);
    assert.equal(
      await evalFrame(
        fh,
        `document.querySelectorAll("#oa-ann-svg path[data-stroke-id]").length`,
      ),
      1,
      "Redo restores stroke",
    );

    // Tap Done -> verify scroll lock is cleanly removed and scrolling works!
    await evalFrame(fh, `document.getElementById("oa-ann-done").click()`);
    await sleep(150);
    const afterDone = await evalFrame(
      fh,
      `(() => {
        window.scrollTo(0, 260);
        return {
          penMode: document.documentElement.classList.contains("oa-ann-pen-mode"),
          eraserMode: document.documentElement.classList.contains("oa-ann-eraser-mode"),
          active: document.getElementById("oa-ann-pill").getAttribute("data-active"),
          touchAction: getComputedStyle(document.documentElement).touchAction,
          scrollY: Math.round(window.scrollY),
        };
      })()`,
    );
    assert.equal(afterDone.penMode, false);
    assert.equal(afterDone.eraserMode, false);
    assert.equal(afterDone.active, "false");
    assert.notEqual(
      afterDone.touchAction,
      "none",
      "Done must restore touch-action from none",
    );
    assert.ok(
      afterDone.scrollY >= 200,
      `Normal scrolling should work after Done (scrollY=${afterDone.scrollY})`,
    );
    console.log(
      "PASS 1/2: Touch drawing, stroke size, undo/redo, Clear? confirm, and Done scroll restore work cleanly on 402x874.",
    );

    // --- PART 2: Matrix verification across 375x667, 390x844, 402x874, 1280x800 (light & dark) on artifact + /a/scratchpad ---
    const matrix = [
      {
        name: "artifact-402x874-light",
        url: `${ORIGIN}/a/${art.id}`,
        w: 402,
        h: 874,
        mobile: true,
        theme: "light",
        isPad: false,
      },
      {
        name: "artifact-402x874-dark",
        url: `${ORIGIN}/a/${art.id}`,
        w: 402,
        h: 874,
        mobile: true,
        theme: "dark",
        isPad: false,
      },
      {
        name: "artifact-390x844-light",
        url: `${ORIGIN}/a/${art.id}`,
        w: 390,
        h: 844,
        mobile: true,
        theme: "light",
        isPad: false,
      },
      {
        name: "artifact-390x844-dark",
        url: `${ORIGIN}/a/${art.id}`,
        w: 390,
        h: 844,
        mobile: true,
        theme: "dark",
        isPad: false,
      },
      {
        name: "artifact-375x667-light",
        url: `${ORIGIN}/a/${art.id}`,
        w: 375,
        h: 667,
        mobile: true,
        theme: "light",
        isPad: false,
      },
      {
        name: "artifact-375x667-dark",
        url: `${ORIGIN}/a/${art.id}`,
        w: 375,
        h: 667,
        mobile: true,
        theme: "dark",
        isPad: false,
      },
      {
        name: "scratchpad-402x874-light",
        url: `${ORIGIN}/a/scratchpad`,
        w: 402,
        h: 874,
        mobile: true,
        theme: "light",
        isPad: true,
      },
      {
        name: "scratchpad-402x874-dark",
        url: `${ORIGIN}/a/scratchpad`,
        w: 402,
        h: 874,
        mobile: true,
        theme: "dark",
        isPad: true,
      },
      {
        name: "scratchpad-390x844-light",
        url: `${ORIGIN}/a/scratchpad`,
        w: 390,
        h: 844,
        mobile: true,
        theme: "light",
        isPad: true,
      },
      {
        name: "scratchpad-390x844-dark",
        url: `${ORIGIN}/a/scratchpad`,
        w: 390,
        h: 844,
        mobile: true,
        theme: "dark",
        isPad: true,
      },
      {
        name: "scratchpad-375x667-dark",
        url: `${ORIGIN}/a/scratchpad`,
        w: 375,
        h: 667,
        mobile: true,
        theme: "dark",
        isPad: true,
      },
      {
        name: "artifact-1280x800-light",
        url: `${ORIGIN}/a/${art.id}`,
        w: 1280,
        h: 800,
        mobile: false,
        theme: "light",
        isPad: false,
      },
      {
        name: "artifact-1280x800-dark",
        url: `${ORIGIN}/a/${art.id}`,
        w: 1280,
        h: 800,
        mobile: false,
        theme: "dark",
        isPad: false,
      },
      {
        name: "scratchpad-1280x800-light",
        url: `${ORIGIN}/a/scratchpad`,
        w: 1280,
        h: 800,
        mobile: false,
        theme: "light",
        isPad: true,
      },
      {
        name: "scratchpad-1280x800-dark",
        url: `${ORIGIN}/a/scratchpad`,
        w: 1280,
        h: 800,
        mobile: false,
        theme: "dark",
        isPad: true,
      },
    ];

    for (const m of matrix) {
      await setViewport(m);
      await cdp.send("Page.navigate", { url: m.url });
      await sleep(750);
      fh = await findFrameHandle();
      await evalHost(
        `localStorage.setItem("oa-theme",${JSON.stringify(m.theme)});document.documentElement.dataset.theme=${JSON.stringify(m.theme)}`,
      );
      await evalFrame(
        fh,
        `document.documentElement.dataset.theme=${JSON.stringify(m.theme)}`,
      );
      await evalFrame(
        fh,
        `(() => { const b = document.getElementById("oa-ann-draw"); if (b && b.getAttribute("aria-pressed") !== "true") b.click(); })()`,
      );
      await sleep(220);

      const host = await evalHost(
        `({ sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth })`,
      );
      const frame = await evalFrame(
        fh,
        `(() => {
          const pill = document.getElementById("oa-ann-pill");
          const r = pill.getBoundingClientRect();
          const hint = document.querySelector(".oa-pad-hint");
          const doneBtn = document.getElementById("oa-ann-done");
          return {
            sw: document.documentElement.scrollWidth,
            cw: document.documentElement.clientWidth,
            pillLeft: Math.round(r.left),
            pillRight: Math.round(r.right),
            pillWidth: Math.round(r.width),
            pillHeight: Math.round(r.height),
            pillScrollW: pill.scrollWidth,
            pillClientW: pill.clientWidth,
            doneDisplay: getComputedStyle(doneBtn).display,
            hintDisplay: hint ? getComputedStyle(hint).display : null,
          };
        })()`,
      );

      assert.ok(
        host.sw <= host.cw,
        `${m.name}: host horizontal overflow ${host.sw} > ${host.cw}`,
      );
      assert.ok(
        frame.sw <= frame.cw,
        `${m.name}: frame horizontal overflow ${frame.sw} > ${frame.cw}`,
      );
      assert.ok(
        frame.pillLeft >= 0 && frame.pillRight <= frame.cw,
        `${m.name}: pill clipped (${frame.pillLeft}..${frame.pillRight} in cw=${frame.cw})`,
      );
      assert.ok(
        frame.pillScrollW <= frame.pillClientW,
        `${m.name}: pill internal overflow ${frame.pillScrollW} > ${frame.pillClientW}`,
      );
      if (m.mobile) {
        assert.notEqual(
          frame.doneDisplay,
          "none",
          `${m.name}: Done button should show when drawing on phone`,
        );
        if (m.isPad) {
          assert.equal(
            frame.hintDisplay,
            "none",
            `${m.name}: desktop right-click hint must be hidden on touch phone`,
          );
        }
      } else {
        assert.equal(
          frame.doneDisplay,
          "none",
          `${m.name}: desktop pill must not show mobile-only Done button`,
        );
        assert.ok(
          frame.pillHeight <= 40,
          `${m.name}: desktop pill must remain compact single-row (${frame.pillHeight}px)`,
        );
        if (m.isPad) {
          assert.notEqual(
            frame.hintDisplay,
            "none",
            `${m.name}: desktop scratchpad keeps right-click hint`,
          );
        }
      }
      await saveShot(m.name);
      console.log(
        `  OK ${m.name}: host ${host.sw}/${host.cw}, frame ${frame.sw}/${frame.cw}, pill=${frame.pillWidth}x${frame.pillHeight} [${frame.pillLeft}..${frame.pillRight}]`,
      );
    }

    assert.equal(
      consoleErrors.length,
      0,
      `Expected 0 console errors, got: ${JSON.stringify(consoleErrors)}`,
    );
    console.log(
      `PASS 2/2: All ${matrix.length} viewport/theme combinations passed with 0 console errors and 0px horizontal overflow.`,
    );
  } finally {
    if (chrome) {
      chrome.cdp.close();
      chrome.proc.kill("SIGKILL");
    }
    wrangler.kill("SIGKILL");
    rmSync(tmpDir, { recursive: true, force: true });
  }
  process.exit(0);
}

main().catch((err) => {
  console.error("\nDRAW BAR PHONE E2E FAILED:", err);
  process.exit(1);
});
