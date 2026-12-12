#!/usr/bin/env node
// Headless Chrome E2E for Apple Pencil drawing (tests/features/annotations.feature,
// the "Apple Pencil" and "Palm rejection" scenarios). Uses real PointerEvents
// with pointerType "pen" in the sandboxed artifact frame, plus trusted CDP pen,
// touch and scroll-gesture input.
//
// Chrome cannot stand in for iPadOS Safari: Touch.touchType, Scribble and the
// Pencil's own scroll behaviour are checked here only through the handlers'
// logic (synthetic touch events), never on real WebKit.
//
//   node tests/e2e/apple-pencil-e2e.mjs
//   OA_SHOTS_DIR=/tmp/shots node tests/e2e/apple-pencil-e2e.mjs
//   OA_SHOTS_ONLY=before OA_E2E_ROOT=<old checkout> ...   (screenshots only, no asserts)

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

const ROOT =
  process.env.OA_E2E_ROOT ||
  resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const WRANGLER_BIN = join(ROOT, "node_modules/.bin/wrangler");
const PORT = Number(process.env.OA_E2E_PORT || 8796);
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

// coarse=true makes every renderer (the sandboxed frame too) report an iPad-like
// primary pointer: (pointer:coarse) and (hover:none). Device emulation over CDP
// does not reach the cross-origin frame's media queries.
async function launchChrome(userDataDir, coarse = false) {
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
      ...(coarse
        ? [
            "--blink-settings=primaryPointerType=2,availablePointerTypes=2,primaryHoverType=1,availableHoverTypes=1",
          ]
        : []),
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
  const SHOTS_ONLY = process.env.OA_SHOTS_ONLY || "";
  const tmpDir = mkdtempSync(join(tmpdir(), "oa-e2e-pencil-"));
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
    // Own process group, so teardown also stops the workerd child.
    { cwd: ROOT, stdio: ["ignore", "ignore", "pipe"], detached: true },
  );

  let chrome = null;
  try {
    await waitForHealth(ORIGIN);

    async function publish(title, content) {
      const res = await fetch(`${ORIGIN}/api/artifacts`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ title, favicon: "✏️", format: "html", content }),
      });
      assert.equal(res.status, 201, "create artifact failed");
      return res.json();
    }
    const art = await publish(
      "Pencil Review Notes",
      `<main style="max-width:680px;margin:0 auto;padding:24px 18px 160px;">
        <h1 style="margin:0 0 12px;font-size:26px;line-height:1.2">Pencil Review Notes</h1>
        <p id="para" style="margin:0 0 16px;line-height:1.7">Mark up this page with the Pencil. Fingers keep scrolling and zooming the page while the Pencil draws.</p>
        <p style="margin:0 0 16px"><a id="lnk" href="#target">A link</a> · <button id="btn" type="button">A button</button> · <input id="inp" aria-label="A field" placeholder="A field" style="width:120px"></p>
        <section style="padding:16px;border:1px solid var(--oa-border);border-radius:12px;background:var(--oa-surface);margin-bottom:16px">
          <h2 style="margin:0 0 8px;font-size:17px">Draw here</h2>
          <div style="height:300px"></div>
        </section>
        <div id="target" style="height:1400px"></div>
      </main>`,
    );
    // A page the frame bridge reports as canvas mode, with a surface that counts
    // the pointerdowns that reach it the way the canvas runtime's pan handler would.
    const canvasArt = await publish(
      "Canvas Mode Page",
      `<div id="cv" style="position:fixed;inset:0;touch-action:none;overflow:hidden">
        <div class="oa-plane" style="transform:translate(10px,10px) scale(1);width:2000px;height:2000px"><h1>Canvas plane</h1></div>
      </div>
      <script>window.__cvDowns=0;document.getElementById("cv").addEventListener("pointerdown",function(){window.__cvDowns++})</script>`,
    );

    chrome = await launchChrome(chromeDir, true);
    let { cdp } = chrome;
    const consoleErrors = [];
    const iframeSessions = new Set();
    const frameContexts = new Map();
    const wire = async () => {
      await cdp.send("Page.enable");
      await cdp.send("Runtime.enable");
      await cdp.send("Target.setAutoAttach", {
        autoAttach: true,
        waitForDebuggerOnStart: false,
        flatten: true,
      });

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
    };
    await wire();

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

    const count = (h) =>
      evalFrame(
        h,
        `document.querySelectorAll("#oa-ann-svg path[data-stroke-id]").length`,
      );
    const cls = (h, c) =>
      evalFrame(
        h,
        `document.documentElement.classList.contains(${JSON.stringify(c)})`,
      );

    // Frame-side helpers: synthetic pointer/touch events on whatever is under the point.
    const HELPERS = `(() => {
      window.__ptr = (type, x, y, o = {}) => {
        const target = o.target ? document.querySelector(o.target) : (document.elementFromPoint(x, y) || document.body);
        const init = Object.assign({
          bubbles: true, cancelable: true, composed: true, pointerId: 7, pointerType: "pen", isPrimary: true,
          clientX: x, clientY: y, button: type === "pointermove" ? -1 : 0,
          buttons: type === "pointerup" || type === "pointercancel" ? 0 : 1, pressure: 0.5, width: 1, height: 1,
        }, o);
        delete init.target;
        if (init.coalesced) {
          init.coalescedEvents = init.coalesced.map((c) => new PointerEvent("pointermove", Object.assign({}, init, { coalesced: undefined, clientX: c[0], clientY: c[1], pressure: c[2] })));
          delete init.coalesced;
        }
        const ev = new PointerEvent(type, init);
        target.dispatchEvent(ev);
        return ev.defaultPrevented;
      };
      // One pen stroke; pressures[i] applies to step i. Returns whether pointerdown was claimed.
      window.__stroke = (x, y, dx, dy, steps, pressureAt, o = {}) => {
        const claimed = window.__ptr("pointerdown", x, y, Object.assign({ pressure: pressureAt(0) }, o));
        for (let i = 1; i <= steps; i++) window.__ptr("pointermove", x + dx * i, y + dy * i, Object.assign({ pressure: pressureAt(i) }, o));
        window.__ptr("pointerup", x + dx * steps, y + dy * steps, Object.assign({ pressure: 0 }, o));
        return claimed;
      };
      window.__finger = (x, y, o = {}) => window.__stroke(x, y, 12, 3, 8, () => 0.5, Object.assign({ pointerType: "touch", pointerId: 21, width: 24, height: 24 }, o));
      window.__touch = (type, x, y, touchType, sel) => {
        const target = sel ? document.querySelector(sel) : (document.elementFromPoint(x, y) || document.body);
        const ev = new Event(type, { bubbles: true, cancelable: true });
        const list = [{ identifier: 1, clientX: x, clientY: y, touchType, target }];
        Object.defineProperty(ev, "touches", { value: list });
        Object.defineProperty(ev, "changedTouches", { value: list });
        target.dispatchEvent(ev);
        return ev.defaultPrevented;
      };
      window.__last = () => {
        const paths = document.querySelectorAll("#oa-ann-svg path[data-stroke-id]");
        const p = paths[paths.length - 1];
        return p ? { fill: p.getAttribute("fill"), stroke: p.getAttribute("stroke"), sw: p.getAttribute("stroke-width"), d: p.getAttribute("d") } : null;
      };
      return true;
    })()`;

    async function open(url, vp) {
      await setViewport(vp);
      await cdp.send("Page.navigate", { url });
      await sleep(900);
      const h = await findFrameHandle();
      await evalHost(
        `localStorage.setItem("oa-theme",${JSON.stringify(vp.theme)});document.documentElement.dataset.theme=${JSON.stringify(vp.theme)}`,
      );
      await evalFrame(
        h,
        `document.documentElement.dataset.theme=${JSON.stringify(vp.theme)}`,
      );
      await evalFrame(h, HELPERS);
      // Real touch input stays touch; mouse input must stay mouse/pen.
      await cdp.send("Emulation.setEmitTouchEventsForMouse", {
        enabled: false,
        configuration: "desktop",
      });
      await sleep(150);
      return h;
    }
    const frameOrigin = () =>
      evalHost(
        `(() => { const r = document.getElementById("oa-frame").getBoundingClientRect(); return { left: r.left, top: r.top }; })()`,
      );

    // Trusted pen stroke through the browser input pipeline, pressure rising then falling.
    async function cdpPenStroke(x0, y0, steps = 24, dx = 14, amp = 26) {
      const fo = await frameOrigin();
      const at = (i) => ({
        x: Math.round(fo.left + x0 + i * dx),
        y: Math.round(fo.top + y0 + Math.sin(i / 3) * amp),
      });
      const force = (i) => Math.max(0.05, Math.sin((Math.PI * i) / steps));
      await cdp.send("Input.dispatchMouseEvent", {
        type: "mousePressed",
        ...at(0),
        button: "left",
        buttons: 1,
        clickCount: 1,
        pointerType: "pen",
        force: force(0),
      });
      for (let i = 1; i <= steps; i += 1) {
        await cdp.send("Input.dispatchMouseEvent", {
          type: "mouseMoved",
          ...at(i),
          button: "left",
          buttons: 1,
          pointerType: "pen",
          force: force(i),
        });
        await sleep(8);
      }
      await cdp.send("Input.dispatchMouseEvent", {
        type: "mouseReleased",
        ...at(steps),
        button: "left",
        buttons: 0,
        clickCount: 1,
        pointerType: "pen",
        force: 0,
      });
      await sleep(350);
    }

    const TABLET = { w: 1024, h: 768, mobile: true };
    const PHONE = { w: 390, h: 844, mobile: true };

    if (SHOTS_ONLY) {
      // Same trusted pen input on any checkout; used for the "before" pictures.
      for (const [vpName, vp] of [
        ["ipad-1024x768", TABLET],
        ["ipad-820x1180", { w: 820, h: 1180, mobile: true }],
        ["phone-390x844", PHONE],
      ]) {
        for (const theme of ["light", "dark"]) {
          const h = await open(`${ORIGIN}/a/${art.id}`, { ...vp, theme });
          await evalFrame(h, `document.getElementById("oa-ann-draw").click()`);
          await cdpPenStroke(60, 330, 20, vp.w > 500 ? 22 : 12);
          await cdpPenStroke(60, 420, 20, vp.w > 500 ? 22 : 12);
          await saveShot(`${SHOTS_ONLY}-${vpName}-${theme}`);
          await evalFrame(
            h,
            `document.getElementById("oa-ann-undo").click();document.getElementById("oa-ann-undo").click()`,
          );
          await sleep(400);
        }
      }
      console.log(`Saved "${SHOTS_ONLY}" screenshots to ${SHOTS_DIR}`);
      return;
    }

    // --- 1. Direct Pencil-to-draw, Pencil-only auto-on, toggle ---
    let fh = await open(`${ORIGIN}/a/${art.id}`, { ...TABLET, theme: "light" });
    await evalFrame(
      fh,
      `window.__clicks=0;document.getElementById("btn").addEventListener("click",()=>window.__clicks++)`,
    );
    assert.equal(
      await evalFrame(
        fh,
        `getComputedStyle(document.getElementById("oa-ann-pencil")).display`,
      ),
      "none",
      "toggle hidden before any Pencil use",
    );

    for (const sel of ["#lnk", "#btn", "#inp", "#oa-ann-draw"]) {
      const claimed = await evalFrame(
        fh,
        `(() => { const r = document.querySelector(${JSON.stringify(sel)}).getBoundingClientRect(); const x = r.left + r.width / 2, y = r.top + r.height / 2; const o = { target: ${JSON.stringify(sel)} }; const c = window.__ptr("pointerdown", x, y, o); window.__ptr("pointerup", x, y, o); return c; })()`,
      );
      assert.equal(
        claimed,
        false,
        `Pencil tap on ${sel} must not be claimed for drawing`,
      );
      assert.equal(
        await cls(fh, "oa-ann-pen-mode"),
        false,
        `Pencil tap on ${sel} must not start Draw`,
      );
      assert.equal(
        await evalFrame(
          fh,
          `window.__touch("touchstart",0,0,"stylus",${JSON.stringify(sel)})`,
        ),
        false,
        `stylus touchstart on ${sel} keeps its click`,
      );
    }
    await evalFrame(fh, `document.getElementById("btn").click()`);
    assert.equal(await evalFrame(fh, `window.__clicks`), 1);
    assert.equal(await count(fh), 0);

    assert.equal(
      await evalFrame(fh, `window.__touch("touchstart",200,300,"stylus")`),
      true,
      "stylus touchstart on content is claimed (no scroll/Scribble)",
    );
    assert.equal(
      await evalFrame(fh, `window.__touch("touchstart",200,300,"direct")`),
      false,
      "finger touchstart is never claimed",
    );

    // Flat pressure (0.5 the whole way): direct entry, first point kept, fixed-width stroke.
    const claimed = await evalFrame(
      fh,
      `window.__stroke(120, 300, 10, 2, 12, () => 0.5)`,
    );
    await sleep(400);
    assert.equal(
      claimed,
      true,
      "pen pointerdown on content is preventDefault-ed",
    );
    assert.equal(
      await cls(fh, "oa-ann-pen-mode"),
      true,
      "Pencil on content starts Draw",
    );
    assert.equal(
      await cls(fh, "oa-ann-pencil-only"),
      true,
      "first Pencil stroke turns Pencil-only on",
    );
    assert.equal(await count(fh), 1, "direct Pencil stroke is saved");
    let last = await evalFrame(fh, `window.__last()`);
    assert.equal(
      last.fill,
      "none",
      "flat-pressure Pencil stroke stays a fixed-width stroke",
    );
    assert.equal(last.sw, "3");
    assert.ok(
      last.d.startsWith("M 120 300 "),
      `first down-stroke point is kept (d=${last.d.slice(0, 30)})`,
    );
    const tog = await evalFrame(
      fh,
      `(() => { const b = document.getElementById("oa-ann-pencil"); return { display: getComputedStyle(b).display, pressed: b.getAttribute("aria-pressed"), ta: getComputedStyle(document.documentElement).touchAction, taBody: getComputedStyle(document.body).touchAction, taPara: getComputedStyle(document.getElementById("para")).touchAction }; })()`,
    );
    assert.notEqual(tog.display, "none", "toggle shows after Pencil use");
    assert.equal(tog.pressed, "true");
    // Chrome serializes "pan-x pan-y pinch-zoom" as its alias "manipulation".
    const PAN_ZOOM = ["manipulation", "pan-x pan-y pinch-zoom"];
    assert.ok(
      PAN_ZOOM.includes(tog.ta) && PAN_ZOOM.includes(tog.taBody),
      `document allows finger pan + pinch in Pencil-only (html=${tog.ta}, body=${tog.taBody})`,
    );
    assert.notEqual(
      tog.taPara,
      "none",
      "content is not touch-locked in Pencil-only",
    );
    console.log(
      "PASS 1: direct Pencil-to-draw, UI taps untouched, Pencil-only auto-on.",
    );

    // --- 2. Coalesced samples + real pressure -> tapered outline, saved with pressure ---
    await evalFrame(
      fh,
      `(() => {
      window.__ptr("pointerdown", 100, 380, { pressure: 0.1 });
      for (let i = 0; i < 10; i++) {
        const bx = 100 + i * 30, pr = 0.1 + 0.08 * i;
        // 6 sub-frame samples per event; the 0.3px one is jitter and must be dropped.
        window.__ptr("pointermove", bx + 30, 380, { pressure: pr, coalesced: [[bx + 5, 381, pr], [bx + 5.3, 381, pr], [bx + 10, 383, pr], [bx + 15, 384, pr], [bx + 20, 383, pr], [bx + 30, 380, pr]] });
      }
      window.__ptr("pointerup", 400, 380, { pressure: 0 });
    })()`,
    );
    await sleep(500);
    assert.equal(await count(fh), 2);
    last = await evalFrame(fh, `window.__last()`);
    assert.equal(
      last.fill,
      "#ef4444",
      "pressure stroke renders as a filled outline",
    );
    assert.equal(last.sw, "0.9", "thin round edge = 0.3 x width");
    assert.ok(last.d.endsWith(" Z"));
    let api = await (
      await fetch(`${ORIGIN}/api/artifacts/${art.id}/annotations`)
    ).json();
    assert.equal(
      api.strokes.length,
      2,
      "both strokes passed server validation",
    );
    assert.ok(
      api.strokes[0].points.every((pt) => pt.p === undefined),
      "flat stroke saved without pressure",
    );
    const pp = api.strokes[1].points;
    assert.ok(
      pp.every((pt) => typeof pt.p === "number"),
      "pressure saved on every point",
    );
    assert.ok(
      pp.length > 11,
      `sub-frame samples were used (${pp.length} points from 10 move events)`,
    );
    assert.ok(
      pp.some((pt) => pt.y === 384),
      "a point that only exists in the coalesced list was captured",
    );
    assert.ok(
      pp.length <= 51,
      `jitter + simplify keep it compact (${pp.length})`,
    );
    assert.ok(
      Math.max(...pp.map((pt) => pt.p)) - Math.min(...pp.map((pt) => pt.p)) >
        0.5,
    );
    console.log(
      `PASS 2: coalesced samples captured (${pp.length} points), pressure saved, tapered outline rendered.`,
    );

    // --- 3. Palm rejection ---
    const before = await count(fh);
    await evalFrame(fh, `document.getElementById("oa-ann-pencil").click()`); // finger draw back on
    assert.equal(
      await cls(fh, "oa-ann-pencil-only"),
      false,
      "toggle turns Pencil-only off",
    );
    assert.equal(
      await evalFrame(
        fh,
        `getComputedStyle(document.documentElement).touchAction`,
      ),
      "none",
      "finger-draw mode locks scrolling like before",
    );
    assert.equal(
      await evalFrame(fh, `window.__touch("touchmove",200,300,"direct")`),
      true,
      "finger touchmove is blocked in finger-draw mode",
    );
    await evalFrame(
      fh,
      `(() => {
      window.__ptr("pointerdown", 100, 470, { pressure: 0.3 });
      window.__ptr("pointermove", 140, 472, { pressure: 0.6 });
      window.__finger(300, 520);            // palm while the Pencil is down
      window.__ptr("pointermove", 200, 470, { pressure: 0.8 });
      window.__ptr("pointerup", 200, 470, { pressure: 0 });
      window.__finger(320, 540);            // palm just after lift (cooldown)
    })()`,
    );
    await sleep(500);
    assert.equal(
      await count(fh),
      before + 1,
      "palm during the stroke and in the cooldown leaves 0 strokes",
    );
    await evalFrame(fh, `window.__finger(300, 560, { width: 80, height: 70 })`);
    await sleep(300);
    assert.equal(
      await count(fh),
      before + 1,
      "large-contact touch is rejected",
    );
    await evalFrame(fh, `window.__finger(300, 560)`);
    await sleep(400);
    assert.equal(
      await count(fh),
      before + 2,
      "a normal finger draws once the cooldown is over and finger-draw is on",
    );
    // Palm lands first and starts a touch stroke, then the Pencil arrives.
    await evalFrame(
      fh,
      `(() => {
      window.__ptr("pointerdown", 500, 300, { pointerType: "touch", pointerId: 21, width: 24, height: 24 });
      window.__ptr("pointermove", 520, 310, { pointerType: "touch", pointerId: 21, width: 24, height: 24 });
      window.__stroke(520, 480, 10, 0, 10, (i) => 0.2 + i * 0.05);
      window.__ptr("pointerup", 520, 310, { pointerType: "touch", pointerId: 21 });
    })()`,
    );
    await sleep(500);
    assert.equal(
      await count(fh),
      before + 3,
      "palm-first touch stroke is discarded, only the Pencil stroke is kept",
    );
    assert.equal((await evalFrame(fh, `window.__last()`)).fill, "#ef4444");
    // Pencil-only back on: fingers never draw, and are left to the browser.
    await sleep(450);
    await evalFrame(fh, `document.getElementById("oa-ann-pencil").click()`);
    assert.equal(
      await evalFrame(fh, `window.__finger(300, 600)`),
      false,
      "finger pointerdown is not claimed in Pencil-only",
    );
    assert.equal(
      await evalFrame(fh, `window.__touch("touchmove",200,300,"direct")`),
      false,
      "finger touchmove is not blocked in Pencil-only",
    );
    assert.equal(
      await evalFrame(fh, `window.__touch("touchmove",200,300,"stylus")`),
      true,
      "stylus touchmove is still blocked in Pencil-only",
    );
    await sleep(300);
    assert.equal(
      await count(fh),
      before + 3,
      "finger leaves no ink in Pencil-only",
    );
    console.log(
      "PASS 3: palm rejection (during stroke, cooldown, large contact, palm-first) and Pencil-only finger handling.",
    );

    // --- 4. pointercancel / lost capture never leave a stuck stroke ---
    for (const endType of ["pointercancel", "lostpointercapture"]) {
      await evalFrame(
        fh,
        `(() => {
        window.__ptr("pointerdown", 100, 620, { pressure: 0.4 });
        window.__ptr("pointermove", 160, 625, { pressure: 0.7 });
        window.__ptr(${JSON.stringify(endType)}, 160, 625, { pressure: 0 });
      })()`,
      );
      await sleep(200);
      assert.equal(
        await cls(fh, "oa-ann-drawing"),
        false,
        `${endType}: drawing state cleared`,
      );
      assert.equal(
        await evalFrame(
          fh,
          `document.querySelectorAll("#oa-ann-svg path").length`,
        ),
        before + 3,
        `${endType}: unfinished path removed`,
      );
    }
    await sleep(450);
    await evalFrame(
      fh,
      `window.__stroke(100, 620, 10, 1, 10, (i) => 0.2 + i * 0.06)`,
    );
    await sleep(400);
    assert.equal(
      await count(fh),
      before + 4,
      "drawing works again after a cancel",
    );
    console.log("PASS 4: pointercancel and lostpointercapture clean up.");

    // --- 5. Hover preview ---
    const nibAt = (extra = "") =>
      evalFrame(
        fh,
        `(() => { ${extra} const n = document.getElementById("oa-ann-nib"); const s = getComputedStyle(n); return { display: s.display, w: s.width, color: s.color, left: n.style.left }; })()`,
      );
    let nib = await nibAt(
      `window.__ptr("pointermove", 300, 200, { buttons: 0, pressure: 0 });`,
    );
    assert.equal(nib.display, "block", "hover shows the nib ring");
    assert.equal(nib.w, "8px");
    assert.equal(nib.color, "rgb(239, 68, 68)", "ring uses the ink colour");
    assert.equal(nib.left, "300px");
    nib = await nibAt(
      `const r = document.getElementById("oa-ann-undo").getBoundingClientRect(); window.__ptr("pointermove", r.left + 5, r.top + 5, { buttons: 0, pressure: 0 });`,
    );
    assert.equal(nib.display, "none", "ring hides over the toolbar");
    nib = await nibAt(
      `window.__ptr("pointermove", 300, 200, { buttons: 0, pressure: 0 }); document.dispatchEvent(new PointerEvent("pointerleave", { pointerType: "pen" }));`,
    );
    assert.equal(nib.display, "none", "ring hides on pointerleave");
    nib = await nibAt(
      `window.__ptr("pointermove", 300, 200, { buttons: 0, pressure: 0 }); window.__ptr("pointerdown", 300, 200, { pressure: 0.3 });`,
    );
    assert.equal(nib.display, "none", "ring hides on touch-down");
    await evalFrame(fh, `window.__ptr("pointercancel", 300, 200)`);
    nib = await nibAt(
      `window.__ptr("pointermove", 300, 200, { buttons: 0, pressure: 0, pointerType: "mouse" });`,
    );
    assert.equal(nib.display, "none", "a mouse never shows the ring");
    console.log("PASS 5: hover ring shows and hides.");

    // --- 6. Barrel eraser ---
    await sleep(450);
    const beforeErase = await count(fh);
    // Stroke from step 4 runs y=620..630 from x=100..200.
    for (const init of [
      { button: 5, buttons: 32 },
      { button: 0, buttons: 33 },
    ]) {
      await evalFrame(
        fh,
        `(() => {
        const o = ${JSON.stringify(init)};
        window.__ptr("pointerdown", 150, 590, o);
        window.__ptr("pointermove", 150, 650, Object.assign({}, o, { button: -1 }));
        window.__ptr("pointerup", 150, 650, { button: o.button });
      })()`,
      );
      await sleep(400);
      assert.equal(
        await count(fh),
        beforeErase - 1,
        `barrel ${JSON.stringify(init)} erases the stroke under it`,
      );
      assert.equal(
        await cls(fh, "oa-ann-pen-mode"),
        true,
        "still in Draw mode after the barrel erase",
      );
      assert.equal(await cls(fh, "oa-ann-eraser-mode"), false);
      assert.equal(
        await evalFrame(
          fh,
          `getComputedStyle(document.getElementById("oa-ann-eraser-cursor")).display`,
        ),
        "none",
        "eraser ring is hidden after release",
      );
      await evalFrame(fh, `document.getElementById("oa-ann-undo").click()`);
      await sleep(450);
      assert.equal(
        await count(fh),
        beforeErase,
        "the barrel erase is one undo step",
      );
    }
    console.log("PASS 6: barrel eraser (button 5 and buttons & 32).");

    // --- 7. Trusted pen input, real finger scroll, save + reload ---
    await cdpPenStroke(520, 200);
    last = await evalFrame(fh, `window.__last()`);
    assert.equal(
      await count(fh),
      beforeErase + 1,
      "trusted CDP pen stroke draws",
    );
    assert.equal(
      last.fill,
      "#ef4444",
      "trusted pen pressure gives a tapered outline",
    );
    const fo = await frameOrigin();
    const scrollBy = async () => {
      const y0 = await evalFrame(fh, `window.scrollY`);
      await cdp.send("Input.synthesizeScrollGesture", {
        x: Math.round(fo.left + 300),
        y: Math.round(fo.top + 400),
        yDistance: -300,
        gestureSourceType: "touch",
        speed: 1600,
      });
      await sleep(300);
      return (await evalFrame(fh, `window.scrollY`)) - y0;
    };
    const n7 = await count(fh);
    const scrolled = await scrollBy();
    assert.ok(
      scrolled >= 200,
      `real finger swipe scrolls the page in Pencil-only Draw mode (moved ${scrolled}px)`,
    );
    await sleep(300);
    assert.equal(await count(fh), n7, "the finger swipe left 0 strokes");
    await evalFrame(fh, `document.getElementById("oa-ann-pencil").click()`);
    const lockedScroll = await scrollBy();
    assert.equal(
      lockedScroll,
      0,
      "with finger-draw on, the same swipe does not scroll (it draws)",
    );
    await sleep(500);
    const afterFingerDraw = await count(fh);
    assert.equal(
      afterFingerDraw,
      n7 + 1,
      "with finger-draw on, the swipe drew a stroke",
    );
    await sleep(600);

    api = await (
      await fetch(`${ORIGIN}/api/artifacts/${art.id}/annotations`)
    ).json();
    assert.equal(
      api.strokes.length,
      afterFingerDraw,
      "every stroke on screen is saved on the server",
    );
    const fills = await evalFrame(
      fh,
      `Array.from(document.querySelectorAll("#oa-ann-svg path[data-stroke-id]")).map((p) => p.getAttribute("fill") + "|" + p.getAttribute("d")).sort().join(";")`,
    );
    fh = await open(`${ORIGIN}/a/${art.id}`, { ...TABLET, theme: "light" });
    await sleep(500);
    assert.equal(await count(fh), afterFingerDraw, "strokes survive a reload");
    assert.equal(
      await evalFrame(
        fh,
        `Array.from(document.querySelectorAll("#oa-ann-svg path[data-stroke-id]")).map((p) => p.getAttribute("fill") + "|" + p.getAttribute("d")).sort().join(";")`,
      ),
      fills,
      "reloaded strokes render identically (tapered and fixed-width)",
    );
    assert.ok(
      api.drawingSvg.includes(' Z" fill="#ef4444"'),
      "server SVG export has the tapered outline",
    );
    console.log(
      `PASS 7: trusted pen stroke, finger scroll ${scrolled}px with 0 ink, ${afterFingerDraw} strokes saved and reloaded identically.`,
    );

    // --- 8. Scratchpad: Pencil sketches over the editable sheet ---
    fh = await open(`${ORIGIN}/a/scratchpad`, { ...TABLET, theme: "light" });
    const padBody = await evalFrame(
      fh,
      `(() => { const r = document.getElementById("oa-pad-body").getBoundingClientRect(); return { x: Math.round(r.left + 40), y: Math.round(r.top + 40) }; })()`,
    );
    const pad0 = await count(fh);
    await evalFrame(
      fh,
      `(() => {
      window.__ptr("pointerdown", ${padBody.x}, ${padBody.y}, { pressure: 0.2 });
      for (let i = 1; i <= 12; i++) window.__ptr("pointermove", ${padBody.x} + i * 12, ${padBody.y} + i * 2, { pressure: 0.2 + i * 0.05 });
      window.__finger(${padBody.x} + 300, ${padBody.y} + 120);
      window.__ptr("pointerup", ${padBody.x} + 144, ${padBody.y} + 24, { pressure: 0 });
    })()`,
    );
    await sleep(600);
    assert.equal(
      await count(fh),
      pad0 + 1,
      "scratchpad: Pencil draws on the editable sheet, palm leaves nothing",
    );
    assert.equal((await evalFrame(fh, `window.__last()`)).fill, "#ef4444");
    assert.equal(await cls(fh, "oa-ann-pencil-only"), true);
    const padFo = await frameOrigin();
    const padY0 = await evalFrame(fh, `window.scrollY`);
    await evalFrame(fh, `document.body.style.minHeight="2400px"`);
    await cdp.send("Input.synthesizeScrollGesture", {
      x: Math.round(padFo.left + 300),
      y: Math.round(padFo.top + 450),
      yDistance: -250,
      gestureSourceType: "touch",
      speed: 1600,
    });
    await sleep(300);
    assert.ok(
      (await evalFrame(fh, `window.scrollY`)) - padY0 >= 150,
      "scratchpad: finger swipe scrolls in Pencil-only Draw mode",
    );
    assert.equal(
      await count(fh),
      pad0 + 1,
      "scratchpad: finger swipe left 0 strokes",
    );
    await cdpPenStroke(80, 380);
    await sleep(500);
    fh = await open(`${ORIGIN}/a/scratchpad`, { ...TABLET, theme: "light" });
    await sleep(500);
    assert.equal(
      await count(fh),
      pad0 + 2,
      "scratchpad: strokes survive a reload",
    );
    console.log(
      "PASS 8: scratchpad Pencil drawing, palm rejection, finger scroll, reload.",
    );

    // --- 9. Canvas-mode page: the stroke must not also pan the canvas ---
    fh = await open(`${ORIGIN}/a/${canvasArt.id}`, {
      ...TABLET,
      theme: "light",
    });
    assert.equal(await evalFrame(fh, `window.__oaMode`), "canvas");
    await evalFrame(
      fh,
      `window.__stroke(300, 300, 10, 2, 10, (i) => 0.2 + i * 0.06)`,
    );
    await sleep(400);
    assert.equal(await count(fh), 1, "canvas mode: Pencil draws");
    assert.equal(
      await evalFrame(fh, `window.__cvDowns`),
      0,
      "canvas mode: the Pencil stroke never reaches the canvas pan handler",
    );
    await sleep(450);
    await evalFrame(fh, `window.__finger(300, 400)`);
    await sleep(300);
    assert.equal(
      await evalFrame(fh, `window.__cvDowns`),
      1,
      "canvas mode: a finger reaches the canvas (pan/zoom) in Pencil-only",
    );
    assert.equal(await count(fh), 1, "canvas mode: finger leaves no ink");
    assert.equal(
      await evalFrame(
        fh,
        `getComputedStyle(document.getElementById("cv")).touchAction`,
      ),
      "none",
      "canvas keeps its own touch-action so its own pan/pinch code keeps working",
    );
    console.log(
      "PASS 9: canvas-mode page keeps Pencil and finger gestures apart.",
    );

    // --- 10. Toggle fits: light + dark, tablet + phones, zero overflow ---
    for (const [vpName, vp] of [
      ["ipad-1024x768", TABLET],
      ["ipad-768x1024", { w: 768, h: 1024, mobile: true }],
      ["ipad-820x1180", { w: 820, h: 1180, mobile: true }],
      ["ipad-1180x820", { w: 1180, h: 820, mobile: true }],
      ["ipad-1366x1024", { w: 1366, h: 1024, mobile: true }],
      ["phone-390x844", PHONE],
      ["phone-375x667", { w: 375, h: 667, mobile: true }],
      ["phone-395x800", { w: 395, h: 800, mobile: true }],
      ["split-640x768", { w: 640, h: 768, mobile: true }],
      ["split-641x768", { w: 641, h: 768, mobile: true }],
    ]) {
      for (const theme of ["light", "dark"]) {
        fh = await open(`${ORIGIN}/a/${art.id}`, { ...vp, theme });
        if (theme === "light" && vpName === "ipad-1024x768") {
          await evalFrame(
            fh,
            `document.getElementById("oa-ann-clear").click();document.getElementById("oa-ann-clear").click()`,
          );
          await sleep(600);
        }
        const step = vp.w > 500 ? 22 : 12;
        await cdpPenStroke(60, 330, 20, step);
        await cdpPenStroke(60, 420, 20, step);
        const m = await evalFrame(
          fh,
          `(() => {
          const pill = document.getElementById("oa-ann-pill"), b = document.getElementById("oa-ann-pencil");
          const r = pill.getBoundingClientRect(), br = b.getBoundingClientRect();
          return { sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth, left: r.left, right: r.right, bottom: r.bottom, vh: innerHeight,
            psw: pill.scrollWidth, pcw: pill.clientWidth, bw: br.width, bh: br.height, bl: br.left, brr: br.right, pressed: b.getAttribute("aria-pressed"),
            penMode: document.documentElement.classList.contains("oa-ann-pen-mode"), strokes: document.querySelectorAll("#oa-ann-svg path[data-stroke-id]").length,
            rows: Array.from(pill.querySelectorAll(".oa-ann-row")).map((row) => row.scrollWidth - row.clientWidth),
            coarse: matchMedia("(pointer:coarse)").matches, centre: Math.abs((r.left + r.right) / 2 - document.documentElement.clientWidth / 2), pillH: r.height,
            lbl: getComputedStyle(b.querySelector(".oa-ann-lbl")).display,
            ctl: Array.from(pill.querySelectorAll("button")).filter((x) => getComputedStyle(x).display !== "none").map((x) => { const q = x.getBoundingClientRect(); return { id: x.id || x.className + (x.dataset.color || x.dataset.width || ""), l: q.left, t: q.top, r: q.right, b: q.bottom }; }) };
        })()`,
        );
        const host = await evalHost(
          `({ sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth })`,
        );
        const tag = `${vpName}-${theme}`;
        assert.equal(m.penMode, true, `${tag}: trusted Pencil started Draw`);
        assert.equal(m.pressed, "true", `${tag}: toggle on`);
        assert.ok(
          m.bw >= 30 && m.bh >= 34,
          `${tag}: toggle is visible and tappable (${m.bw}x${m.bh})`,
        );
        assert.ok(
          host.sw <= host.cw,
          `${tag}: host overflow ${host.sw} > ${host.cw}`,
        );
        assert.ok(m.sw <= m.cw, `${tag}: frame overflow ${m.sw} > ${m.cw}`);
        assert.ok(
          m.left >= 0 && m.right <= m.cw && m.bottom <= m.vh,
          `${tag}: toolbar inside the viewport [${m.left}..${m.right}]`,
        );
        assert.ok(
          m.psw <= m.pcw,
          `${tag}: toolbar content overflows (${m.psw} > ${m.pcw})`,
        );
        assert.ok(
          m.rows.every((o) => o <= 0),
          `${tag}: a toolbar row overflows (${m.rows})`,
        );
        assert.ok(
          m.bl >= m.left && m.brr <= m.right,
          `${tag}: toggle inside the toolbar`,
        );
        // Full touch dock: two rows, centred, every control present, big enough, none overlapping.
        assert.equal(m.coarse, true, `${tag}: frame reports a coarse pointer`);
        assert.ok(
          m.pillH > 70 && m.centre <= 1,
          `${tag}: 2-row dock centred (h=${m.pillH}, off-centre=${m.centre})`,
        );
        const ids = m.ctl.map((c) => c.id);
        for (const need of [
          "oa-ann-draw",
          "oa-ann-eraser",
          "oa-ann-pencil",
          "oa-ann-undo",
          "oa-ann-redo",
          "oa-ann-hide",
          "oa-ann-clear",
          "oa-ann-done",
        ]) {
          assert.ok(ids.includes(need), `${tag}: ${need} visible`);
        }
        assert.equal(
          ids.filter((id) => id.startsWith("oa-ann-swatch")).length,
          4,
          `${tag}: 4 colour swatches`,
        );
        assert.equal(
          ids.filter((id) => id.startsWith("oa-ann-size")).length,
          3,
          `${tag}: 3 stroke sizes`,
        );
        for (const c of m.ctl) {
          assert.ok(
            c.b - c.t >= 34 && c.r - c.l >= 30,
            `${tag}: ${c.id} is ${Math.round(c.r - c.l)}x${Math.round(c.b - c.t)}`,
          );
          assert.ok(
            c.l >= m.left && c.r <= m.right,
            `${tag}: ${c.id} inside the dock`,
          );
          for (const o of m.ctl) {
            if (o !== c)
              assert.ok(
                c.r <= o.l + 0.5 ||
                  o.r <= c.l + 0.5 ||
                  c.b <= o.t + 0.5 ||
                  o.b <= c.t + 0.5,
                `${tag}: ${c.id} overlaps ${o.id}`,
              );
          }
        }
        assert.equal(
          m.lbl !== "none",
          vp.w > 640,
          `${tag}: "Pencil only" label shown on tablets, icon only on phones`,
        );
        await saveShot(`after-${tag}`);
        console.log(
          `  OK ${tag}: frame ${m.sw}/${m.cw}, toolbar [${Math.round(m.left)}..${Math.round(m.right)}], toggle ${Math.round(m.bw)}x${Math.round(m.bh)}, strokes ${m.strokes}`,
        );
        if (!(theme === "dark" && vpName === "split-641x768")) {
          await evalFrame(
            fh,
            `document.getElementById("oa-ann-undo").click();document.getElementById("oa-ann-undo").click()`,
          );
          await sleep(450);
        }
      }
    }

    console.log(
      "PASS 10: full touch dock fits in light + dark on iPads and phones.",
    );

    // --- 11. Desktop mouse (pointer: fine) keeps the compact bottom-right pill ---
    chrome.cdp.close();
    chrome.proc.kill("SIGKILL");
    iframeSessions.clear();
    frameContexts.clear();
    chrome = await launchChrome(join(tmpDir, "chrome-fine"), false);
    cdp = chrome.cdp;
    await wire();
    for (const theme of ["light", "dark"]) {
      for (const [vpName, vp] of [
        ["desktop-1280x800", { w: 1280, h: 800, mobile: false }],
        ["desktop-1024x768", { w: 1024, h: 768, mobile: false }],
      ]) {
        fh = await open(`${ORIGIN}/a/${art.id}`, { ...vp, theme });
        await evalFrame(fh, `document.getElementById("oa-ann-draw").click()`);
        const d = await evalFrame(
          fh,
          `(() => { const pill = document.getElementById("oa-ann-pill"), r = pill.getBoundingClientRect();
          return { coarse: matchMedia("(pointer:coarse)").matches, h: r.height, right: document.documentElement.clientWidth - r.right, bottom: innerHeight - r.bottom,
            done: getComputedStyle(document.getElementById("oa-ann-done")).display, sizes: getComputedStyle(pill.querySelector(".oa-ann-sizes")).display,
            dir: getComputedStyle(pill).flexDirection, font: getComputedStyle(document.getElementById("oa-ann-draw")).fontSize,
            sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth }; })()`,
        );
        const tag = `${vpName}-${theme}`;
        assert.equal(d.coarse, false, `${tag}: fine pointer`);
        assert.equal(d.dir, "row", `${tag}: single-row pill`);
        assert.ok(
          d.h < 40 && d.right === 16 && d.bottom === 16,
          `${tag}: compact pill bottom-right (h=${d.h}, right=${d.right}, bottom=${d.bottom})`,
        );
        assert.equal(d.done, "none", `${tag}: no Done button`);
        assert.equal(d.sizes, "none", `${tag}: no size picker`);
        assert.equal(d.font, "11px");
        assert.ok(d.sw <= d.cw, `${tag}: overflow`);
        await saveShot(`after-${tag}`);
        console.log(
          `  OK ${tag}: compact pill ${Math.round(d.h)}px high, 16px from the corner`,
        );
        await evalFrame(fh, `document.getElementById("oa-ann-draw").click()`);
      }
    }
    assert.equal(
      consoleErrors.length,
      0,
      `Expected 0 console errors, got: ${JSON.stringify(consoleErrors)}`,
    );
    console.log(
      "PASS 11: desktop mouse keeps the compact pill. 0 console errors in the whole run.",
    );
  } finally {
    if (chrome) {
      chrome.cdp.close();
      chrome.proc.kill("SIGKILL");
    }
    try {
      process.kill(-wrangler.pid, "SIGKILL");
    } catch {}
    rmSync(tmpDir, { recursive: true, force: true });
  }
  process.exit(0);
}

main().catch((err) => {
  console.error("\nAPPLE PENCIL E2E FAILED:", err);
  process.exit(1);
});
