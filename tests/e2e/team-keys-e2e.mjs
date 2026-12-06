#!/usr/bin/env node
// Real Headless Chrome E2E verification for per-teammate team keys & password-free unlock:
// 1. Owner unlocks /a/, opens Keys modal, mints individual keys for Derek (team-a), Hinnes (team-a), and Sales (team-b)
// 2. Owner assigns an existing password-protected ownerWrap doc to team-a right inside /a/ (sealing its content key!)
// 3. Derek (team-a) opens /a/ -> sees ONLY team-a doc (no team-b, no private, no Keys button), opens password-protected team-a doc with ZERO password prompt!
// 4. Derek (team-a) is blocked from team-b password doc and private doc
// 5. Owner revokes Derek in /a/ Keys modal -> Derek is immediately locked out (401 on /api/artifacts and /api/artifacts/:id/key, page stays locked)
// 6. Hinnes (team-a) with her own separate key still opens the password-protected team-a doc with ZERO password prompt!

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, webcrypto } from "node:crypto";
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
const PORT = 8793;
// Set OA_E2E_SHOTS=<dir> to save Access keys modal screenshots (light/dark x 1280/390).
const SHOTS_DIR = process.env.OA_E2E_SHOTS;
const BASE_URL = `http://127.0.0.1:${PORT}`;
const OWNER_KEY = "oak_e2e_team_owner_key_0123456789abcdef012345";
const OWNER_KEY_SHA256 = createHash("sha256").update(OWNER_KEY).digest("hex");
const WRAP_SECRET = Buffer.from(
  webcrypto.getRandomValues(new Uint8Array(32)),
).toString("base64");

function toB64(bytes) {
  return Buffer.from(bytes).toString("base64");
}

async function encryptWithOwnerWrap(plaintext, password, ownerKey) {
  const te = new TextEncoder();
  const salt = webcrypto.getRandomValues(new Uint8Array(16));
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const saltB64 = toB64(salt);
  const baseKey = await webcrypto.subtle.importKey(
    "raw",
    te.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  const pageKey = await webcrypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: 100000 },
    baseKey,
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"],
  );
  const ct = await webcrypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    pageKey,
    te.encode(plaintext),
  );
  const rawPageKey = new Uint8Array(
    await webcrypto.subtle.exportKey("raw", pageKey),
  );

  // Build ownerWrap matching Open Artifacts' HKDF info "oa-owner-wrap-v1".
  const ownerIkm = await webcrypto.subtle.importKey(
    "raw",
    te.encode(ownerKey),
    "HKDF",
    false,
    ["deriveKey"],
  );
  const wrapKey = await webcrypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: te.encode("open-artifacts"),
      info: te.encode("oa-owner-wrap-v1"),
    },
    ownerIkm,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );
  const wrapIv = webcrypto.getRandomValues(new Uint8Array(12));
  const wrappedKey = await webcrypto.subtle.encrypt(
    { name: "AES-GCM", iv: wrapIv, additionalData: te.encode(saltB64) },
    wrapKey,
    rawPageKey,
  );

  return {
    content: toB64(new Uint8Array(ct)),
    encrypted: {
      salt: saltB64,
      iv: toB64(iv),
      iterations: 100000,
      ownerWrap: {
        iv: toB64(wrapIv),
        key: toB64(new Uint8Array(wrappedKey)),
      },
    },
    teamKey: toB64(rawPageKey),
  };
}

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
    ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id && this.inflight.has(msg.id)) {
        const p = this.inflight.get(msg.id);
        this.inflight.delete(msg.id);
        if (msg.error) p.reject(new Error(msg.error.message ?? "CDP error"));
        else p.resolve(msg.result);
      }
    });
  }
  send(method, params = {}) {
    return new Promise((resolveFn, rejectFn) => {
      const id = ++this.id;
      this.inflight.set(id, { resolve: resolveFn, reject: rejectFn });
      this.ws.send(JSON.stringify({ id, method, params }));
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
  const tmpDir = mkdtempSync(join(tmpdir(), "oa-e2e-teamkeys-"));
  const persistDir = join(tmpDir, "wrangler-state");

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
      "--var",
      `CONTENT_KEY_WRAP_SECRET:${WRAP_SECRET}`,
    ],
    { cwd: ROOT, stdio: ["ignore", "ignore", "pipe"] },
  );
  let wranglerStderr = "";
  wrangler.stderr.on("data", (c) => {
    wranglerStderr += c.toString("utf8");
  });

  const chromes = [];
  async function openBrowser(name) {
    const b = await launchChrome(join(tmpDir, `chrome-${name}`));
    chromes.push(b);
    await b.cdp.send("Page.enable");
    await b.cdp.send("Runtime.enable");
    const evalJs = async (expression) => {
      const r = await b.cdp.send("Runtime.evaluate", {
        expression,
        returnByValue: true,
        awaitPromise: true,
      });
      if (r.exceptionDetails) {
        throw new Error(
          `[${name}] eval failed: ${r.exceptionDetails.text} ${r.exceptionDetails.exception?.description ?? ""}`,
        );
      }
      return r.result?.value;
    };
    const waitFor = async (expr, label, timeoutMs = 10000) => {
      const dl = Date.now() + timeoutMs;
      while (Date.now() < dl) {
        if (await evalJs(expr)) return;
        await sleep(100);
      }
      throw new Error(`[${name}] timed out waiting for: ${label}`);
    };
    return { ...b, evalJs, waitFor };
  }

  try {
    await waitForHealth(BASE_URL);
    console.log("Worker healthy. Publishing test docs...");

    // 1. Existing unassigned password-protected doc with ownerWrap (to be assigned to team-a in /a/ UI!)
    const encExisting = await encryptWithOwnerWrap(
      "<main><h1>Retroactive Team A Spec</h1><p>TOP_SECRET_TEAM_A_CONTENT</p></main>",
      "secret-pw-a",
      OWNER_KEY,
    );
    const existingRes = await fetch(`${BASE_URL}/api/artifacts`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        title: "Existing Password Spec",
        description: "Will be assigned to team-a in UI",
        favicon: "🔐",
        format: "html",
        content: encExisting.content,
        encrypted: encExisting.encrypted,
      }),
    });
    assert.equal(existingRes.status, 201);
    const { id: teamADocId } = await existingRes.json();

    // 2. Team B password-protected doc (pre-assigned to team-b with teamKey)
    const encB = await encryptWithOwnerWrap(
      "<main><h1>Team B Confidential</h1><p>TOP_SECRET_TEAM_B_CONTENT</p></main>",
      "secret-pw-b",
      OWNER_KEY,
    );
    const teamBRes = await fetch(`${BASE_URL}/api/artifacts`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        title: "Team B Confidential",
        description: "Team B only",
        favicon: "💼",
        format: "html",
        orgId: "team-b",
        content: encB.content,
        encrypted: encB.encrypted,
        teamKey: encB.teamKey,
      }),
    });
    assert.equal(teamBRes.status, 201);
    const { id: teamBDocId } = await teamBRes.json();

    // 3. Private owner-only doc
    const privRes = await fetch(`${BASE_URL}/api/artifacts`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        title: "Private Owner Notes",
        description: "Owner only",
        favicon: "🛡️",
        format: "html",
        visibility: "private",
        content: "<main><h1>OWNER_ONLY_PRIVATE</h1></main>",
      }),
    });
    assert.equal(privRes.status, 201);
    const { id: privateDocId } = await privRes.json();

    // --- OWNER FLOW: Unlock /a/, mint Derek & Hinnes keys in Keys modal, assign existing doc to team-a ---
    const owner = await openBrowser("owner");
    await owner.cdp.send("Page.navigate", { url: `${BASE_URL}/a/` });
    await owner.waitFor(
      `!!document.getElementById("oa-key-form")`,
      "owner key form",
    );
    await owner.evalJs(`(() => {
      document.getElementById("oa-key").value = ${JSON.stringify(OWNER_KEY)};
      document.getElementById("oa-key-form").requestSubmit();
    })()`);
    await owner.waitFor(
      `!document.getElementById("oa-dir-list").hidden && !document.getElementById("oa-dir-keys-btn").hidden`,
      "owner directory + Keys button",
    );

    // Open Keys modal and mint Derek (team-a) + Hinnes (team-a).
    await owner.evalJs(`document.getElementById("oa-dir-keys-btn").click()`);
    await owner.waitFor(
      `!document.getElementById("oa-keys-modal").hidden`,
      "Keys modal open",
    );

    async function mintInModal(label, groups) {
      const prevKey = await owner.evalJs(
        `document.getElementById("oa-mint-value").textContent.trim()`,
      );
      await owner.evalJs(`document.getElementById("oa-keys-new").click()`);
      await owner.waitFor(
        `!document.getElementById("oa-key-mint-form").hidden`,
        "New key composer open",
      );
      await owner.evalJs(`(() => {
        document.getElementById("oa-mint-label").value = ${JSON.stringify(label)};
        document.getElementById("oa-mint-groups").value = ${JSON.stringify(groups)};
        document.getElementById("oa-key-mint-form").requestSubmit();
      })()`);
      await owner.waitFor(
        `!document.getElementById("oa-mint-result").hidden && document.getElementById("oa-mint-value").textContent.trim().startsWith("oak_") && document.getElementById("oa-mint-value").textContent.trim() !== ${JSON.stringify(prevKey)}`,
        `minted key for ${label}`,
      );
      const rawKey = await owner.evalJs(
        `document.getElementById("oa-mint-value").textContent.trim()`,
      );
      await owner.waitFor(
        `document.getElementById("oa-keys-list").textContent.includes(${JSON.stringify(label)})`,
        `key list shows ${label}`,
      );
      return rawKey;
    }

    // Checks the modal at 390px and 1280px in both themes: no horizontal
    // overflow, and (with OA_E2E_SHOTS) one screenshot per combination.
    async function checkModal(state) {
      for (const theme of ["light", "dark"]) {
        for (const width of [1280, 390]) {
          await owner.cdp.send("Emulation.setDeviceMetricsOverride", {
            width,
            height: width === 390 ? 844 : 900,
            deviceScaleFactor: 2,
            mobile: width === 390,
          });
          await owner.evalJs(
            `document.documentElement.setAttribute("data-theme", ${JSON.stringify(theme)})`,
          );
          await sleep(350);
          const overflow = await owner.evalJs(`(() => {
            const d = document.querySelector(".oa-keys-dialog");
            const bad = Array.from(d.querySelectorAll("*")).filter((e) => {
              const r = e.getBoundingClientRect();
              return r.width && (r.right > innerWidth + 0.5 || r.left < -0.5);
            }).map((e) => e.id || e.className);
            return { doc: document.documentElement.scrollWidth - innerWidth, dialog: d.scrollWidth - d.clientWidth, bad };
          })()`);
          assert.deepEqual(
            overflow,
            { doc: 0, dialog: 0, bad: [] },
            `${state} ${theme} ${width}px overflows: ${JSON.stringify(overflow)}`,
          );
          if (SHOTS_DIR) {
            const shot = await owner.cdp.send("Page.captureScreenshot", {
              format: "png",
            });
            writeFileSync(
              join(SHOTS_DIR, `keys-${state}-${theme}-${width}.png`),
              Buffer.from(shot.data, "base64"),
            );
          }
        }
      }
      await owner.cdp.send("Emulation.clearDeviceMetricsOverride");
      await owner.evalJs(
        `document.documentElement.removeAttribute("data-theme")`,
      );
    }
    if (SHOTS_DIR) mkdirSync(SHOTS_DIR, { recursive: true });
    await owner.waitFor(
      `!document.getElementById("oa-keys-empty").hidden`,
      "empty state before any teammate key",
    );
    await checkModal("empty");

    const derekKey = await mintInModal("Derek", "team-a");
    const hinnesKey = await mintInModal("Hinnes", "team-a");
    await checkModal("reveal");

    // Composer with a tag, an existing-team suggestion and a quick expiry.
    await owner.evalJs(`(() => {
      document.getElementById("oa-mint-dismiss").click();
      document.getElementById("oa-keys-new").click();
      document.getElementById("oa-mint-label").value = "Priya";
      const g = document.getElementById("oa-mint-groups");
      g.value = "sales";
      g.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
      document.querySelector("#oa-mint-sugg button")?.click();
      const d30 = document.querySelector('input[name="expiry"][value="30"]');
      d30.checked = true;
      d30.dispatchEvent(new Event("change", { bubbles: true }));
    })()`);
    assert.deepEqual(
      await owner.evalJs(
        `Array.from(document.querySelectorAll("#oa-mint-tagbox .oa-keys-tag")).map((t) => t.textContent)`,
      ),
      ["sales", "team-a"],
      "Enter turns typed text into a tag; suggestion click adds an existing team",
    );
    await checkModal("composer");
    await owner.evalJs(`document.getElementById("oa-mint-cancel").click()`);
    await checkModal("list");
    assert.notEqual(
      derekKey,
      hinnesKey,
      "Each teammate must receive a distinct key",
    );
    await owner.evalJs(
      `document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape" }))`,
    );
    await owner.waitFor(
      `document.getElementById("oa-keys-modal").hidden`,
      "Esc closes the Keys modal",
    );
    console.log(
      "PASS 1/5: Owner minted distinct revocable keys for Derek and Hinnes (team-a) via /a/ Keys modal.",
    );

    // Owner assigns existing password-protected doc to team-a right from the /a/ row UI!
    await owner.evalJs(`(() => {
      const row = document.querySelector('li[data-artifact-id="${teamADocId}"]');
      row.querySelector(".oa-dir-team-btn").click();
      const inp = row.querySelector(".oa-dir-team-pop input");
      inp.value = "team-a";
      row.querySelector(".oa-dir-team-save").click();
    })()`);
    await owner.waitFor(
      `document.querySelector('li[data-artifact-id="${teamADocId}"] .oa-dir-team-btn')?.textContent === "team-a"`,
      "existing password doc assigned to team-a",
    );
    console.log(
      "PASS 2/5: Owner assigned existing password-protected ownerWrap doc to team-a in /a/ (sealing content key).",
    );

    // --- TEAMMATE A (Derek): opens /t/team-a in a fresh browser -> immediate key entry at 1440px & 390px ---
    const derek = await openBrowser("derek");
    await derek.cdp.send("Page.navigate", { url: `${BASE_URL}/t/team-a` });
    await derek.waitFor(
      `!!document.getElementById("oa-key-form") && location.pathname === "/a/" && location.search === "?team=team-a"`,
      "derek redirected from /t/team-a to /a/?team=team-a with key form",
    );
    const lockUi = await derek.evalJs(`({
      badgeHidden: document.getElementById("oa-team-badge").hidden,
      badgeText: document.getElementById("oa-team-badge").textContent,
      heading: document.querySelector("#oa-key-form h1").textContent,
      toggleExists: !!document.getElementById("oa-key-toggle"),
    })`);
    assert.equal(lockUi.badgeHidden, false, "Team badge must be visible");
    assert.ok(lockUi.badgeText.includes("team-a"));
    assert.ok(lockUi.heading.toLowerCase().includes("team"));
    assert.equal(lockUi.toggleExists, true);

    // Check fresh unauthenticated key-entry card at 1440px and 390px (light & dark): visible, zero overflow.
    for (const theme of ["light", "dark"]) {
      for (const width of [1440, 390]) {
        await derek.cdp.send("Emulation.setDeviceMetricsOverride", {
          width,
          height: width === 390 ? 844 : 900,
          deviceScaleFactor: 2,
          mobile: width === 390,
        });
        await derek.evalJs(
          `document.documentElement.setAttribute("data-theme", ${JSON.stringify(theme)})`,
        );
        await sleep(150);
        const layout = await derek.evalJs(`(() => {
          const card = document.getElementById("oa-key-form");
          const inp = document.getElementById("oa-key");
          const cr = card.getBoundingClientRect();
          const ir = inp.getBoundingClientRect();
          return {
            overflow: document.documentElement.scrollWidth - innerWidth,
            cardVisible: cr.width > 200 && cr.height > 100 && cr.left >= 0 && cr.right <= innerWidth + 0.5,
            inputVisible: ir.width > 150 && ir.height >= 40,
          };
        })()`);
        assert.deepEqual(
          layout,
          { overflow: 0, cardVisible: true, inputVisible: true },
          `Fresh lock screen ${theme} ${width}px failed layout: ${JSON.stringify(layout)}`,
        );
      }
    }
    await derek.cdp.send("Emulation.clearDeviceMetricsOverride");
    await derek.evalJs(
      `document.documentElement.removeAttribute("data-theme")`,
    );

    // Toggle Show/Hide and verify invalid key rejection before entering valid key.
    await derek.evalJs(`(() => {
      document.getElementById("oa-key-toggle").click();
      document.getElementById("oa-key").value = "oak_invalid_wrong_key";
    })()`);
    assert.equal(
      await derek.evalJs(`document.getElementById("oa-key").type`),
      "text",
      "Show toggle should reveal key input",
    );
    await derek.evalJs(`(() => {
      document.getElementById("oa-key-toggle").click();
      document.getElementById("oa-key-form").requestSubmit();
    })()`);
    await derek.waitFor(
      `document.getElementById("oa-error").textContent.includes("not valid")`,
      "invalid key error shown",
    );

    await derek.evalJs(`(() => {
      document.getElementById("oa-key").value = ${JSON.stringify(derekKey)};
      document.getElementById("oa-key-form").requestSubmit();
    })()`);
    await derek.waitFor(
      `!document.getElementById("oa-dir-list").hidden`,
      "derek directory loaded",
    );
    const derekDir = await derek.evalJs(`({
      rows: Array.from(document.querySelectorAll("#oa-dir-rows li")).map(li => li.getAttribute("data-artifact-id")),
      keysBtnHidden: document.getElementById("oa-dir-keys-btn").hidden,
      newBlankHidden: document.getElementById("oa-dir-new-blank").hidden,
      hasTeamAssign: !!document.querySelector(".oa-dir-team-btn"),
    })`);
    assert.deepEqual(
      derekDir.rows,
      [teamADocId],
      `Derek should see ONLY team-a doc, got: ${JSON.stringify(derekDir.rows)}`,
    );
    assert.equal(
      derekDir.keysBtnHidden,
      false,
      "Viewer must see Keys button to manage/switch/clear their own saved key",
    );
    assert.equal(
      derekDir.newBlankHidden,
      true,
      "Viewer must not see owner-only + New Blank button",
    );
    assert.equal(
      derekDir.hasTeamAssign,
      false,
      "Viewer must not see Team edit",
    );

    // Viewer opens Keys modal -> sees their own key card (Switch/Clear), ZERO owner controls, zero overflow at 1440px & 390px!
    await derek.evalJs(`document.getElementById("oa-dir-keys-btn").click()`);
    await derek.waitFor(
      `!document.getElementById("oa-keys-modal").hidden`,
      "derek Keys modal open",
    );
    const derekModal = await derek.evalJs(`({
      title: document.getElementById("oa-keys-title").textContent,
      browserKeyText: document.getElementById("oa-browser-key").textContent,
      newKeyHidden: document.getElementById("oa-keys-new").hidden,
      listHidden: document.getElementById("oa-keys-list").hidden,
      listHeadHidden: document.getElementById("oa-keys-list-head").hidden,
    })`);
    assert.equal(derekModal.title, "Your access key");
    assert.ok(
      derekModal.browserKeyText.includes("Derek") &&
        derekModal.browserKeyText.includes("team-a"),
      `Expected Derek + team-a in browser key card, got: ${derekModal.browserKeyText}`,
    );
    assert.equal(
      derekModal.newKeyHidden,
      true,
      "Viewer must not see + New key",
    );
    assert.equal(
      derekModal.listHidden,
      true,
      "Viewer must not see owner keys list",
    );
    assert.equal(
      derekModal.listHeadHidden,
      true,
      "Viewer must not see owner keys list header",
    );
    for (const width of [1440, 390]) {
      await derek.cdp.send("Emulation.setDeviceMetricsOverride", {
        width,
        height: width === 390 ? 844 : 900,
        deviceScaleFactor: 2,
        mobile: width === 390,
      });
      await sleep(150);
      const modalOverflow = await derek.evalJs(`(() => {
        const d = document.querySelector(".oa-keys-dialog");
        return { doc: document.documentElement.scrollWidth - innerWidth, dialog: d.scrollWidth - d.clientWidth };
      })()`);
      assert.deepEqual(
        modalOverflow,
        { doc: 0, dialog: 0 },
        `Viewer Keys modal ${width}px overflows: ${JSON.stringify(modalOverflow)}`,
      );
    }
    await derek.cdp.send("Emulation.clearDeviceMetricsOverride");

    // Viewer tests Switch key (invalid rejected, valid switches) and Clear key -> lock card!
    await derek.evalJs(`document.getElementById("oa-switch-key-btn").click()`);
    await derek.waitFor(
      `!document.getElementById("oa-switch-key-form").hidden`,
      "switch key form open",
    );
    await derek.evalJs(`(() => {
      document.getElementById("oa-switch-key-input").value = "oak_bad_switch";
      document.getElementById("oa-switch-key-form").requestSubmit();
    })()`);
    await derek.waitFor(
      `document.getElementById("oa-switch-key-err").textContent.includes("not valid")`,
      "invalid switch key rejected",
    );
    await derek.evalJs(`(() => {
      document.getElementById("oa-switch-key-input").value = ${JSON.stringify(hinnesKey)};
      document.getElementById("oa-switch-key-form").requestSubmit();
    })()`);
    await derek.waitFor(
      `document.getElementById("oa-keys-modal").hidden`,
      "valid switch key closes modal",
    );
    await derek.evalJs(`document.getElementById("oa-dir-keys-btn").click()`);
    await derek.waitFor(
      `document.getElementById("oa-browser-key").textContent.includes("Hinnes")`,
      "switched key shows Hinnes",
    );
    await derek.evalJs(`document.getElementById("oa-clear-key-btn").click()`);
    await derek.waitFor(
      `!document.getElementById("oa-dir-locked").hidden && document.getElementById("oa-dir-list").hidden && localStorage.getItem("oa-key") === null`,
      "clear key logs out to lock card",
    );
    // Re-enter Derek's key for the subsequent auto-unlock & revocation checks.
    await derek.evalJs(`(() => {
      document.getElementById("oa-key").value = ${JSON.stringify(derekKey)};
      document.getElementById("oa-key-form").requestSubmit();
    })()`);
    await derek.waitFor(
      `!document.getElementById("oa-dir-list").hidden`,
      "derek re-signed in after clear",
    );

    // Navigate Derek to the password-protected team-a doc -> opens with ZERO password prompt!
    await derek.cdp.send("Page.navigate", {
      url: `${BASE_URL}/a/${teamADocId}`,
    });
    await derek.waitFor(
      `document.getElementById("oa-frame")?.style.display === "block"`,
      "derek auto-unlocked team-a password doc",
    );
    const derekSrcdoc = await derek.evalJs(
      `document.getElementById("oa-frame").srcdoc`,
    );
    assert.ok(
      derekSrcdoc.includes("TOP_SECRET_TEAM_A_CONTENT"),
      "Decrypted Team A content missing in iframe srcdoc",
    );
    console.log(
      "PASS 3/5: Derek (team-a) opened password-protected team-a doc with ZERO password prompt.",
    );

    // Derek is blocked from team-b password doc and private doc.
    await derek.cdp.send("Page.navigate", {
      url: `${BASE_URL}/a/${teamBDocId}`,
    });
    await sleep(600);
    const derekTeamB = await derek.evalJs(`({
      frameShown: document.getElementById("oa-frame")?.style.display === "block",
      unlockVisible: getComputedStyle(document.getElementById("oa-unlock-box")).visibility !== "hidden"
        && document.getElementById("oa-unlock-box").style.display !== "none",
      srcdoc: document.getElementById("oa-frame")?.srcdoc || "",
    })`);
    assert.equal(
      derekTeamB.frameShown,
      false,
      "Derek must NOT unlock team-b doc",
    );
    assert.equal(
      derekTeamB.unlockVisible,
      true,
      "Password box must remain locked",
    );
    assert.equal(
      derekTeamB.srcdoc.includes("TOP_SECRET_TEAM_B_CONTENT"),
      false,
      "Team B plaintext leaked!",
    );

    const derekPrivStatus = (
      await fetch(`${BASE_URL}/api/artifacts/${privateDocId}/raw`, {
        headers: { "x-oa-key": derekKey },
      })
    ).status;
    assert.equal(
      derekPrivStatus,
      404,
      "Derek must be blocked from private doc",
    );
    console.log(
      "PASS 4/5: Derek (team-a) is strictly blocked from team-b doc and private doc.",
    );

    // --- REVOCATION: Owner revokes Derek in /a/ Keys modal; Derek locked out, Hinnes keeps working! ---
    await owner.evalJs(`document.getElementById("oa-dir-keys-btn").click()`);
    await owner.waitFor(
      `!document.getElementById("oa-keys-modal").hidden && document.querySelectorAll("#oa-keys-list li").length >= 2`,
      "Keys modal list loaded",
    );
    await owner.evalJs(`(() => {
      const items = Array.from(document.querySelectorAll("#oa-keys-list li"));
      const derekRow = items.find(li => li.textContent.includes("Derek"));
      derekRow.querySelector(".oa-keys-revoke").click();
      derekRow.querySelector(".oa-keys-revoke-confirm").click();
    })()`);
    await owner.waitFor(
      `Array.from(document.querySelectorAll("#oa-keys-list li")).find(li => li.textContent.includes("Derek"))?.textContent.includes("Revoked")`,
      "Derek key marked Revoked",
    );

    // Verify Derek is immediately locked out (401 on API and page stays locked in browser).
    assert.equal(
      (
        await fetch(`${BASE_URL}/api/artifacts`, {
          headers: { "x-oa-key": derekKey },
        })
      ).status,
      401,
      "Revoked Derek key must 401 on /api/artifacts",
    );
    assert.equal(
      (
        await fetch(`${BASE_URL}/api/artifacts/${teamADocId}/key`, {
          headers: { "x-oa-key": derekKey },
        })
      ).status,
      401,
      "Revoked Derek key must 401 on /api/artifacts/:id/key",
    );
    await derek.cdp.send("Page.navigate", {
      url: `${BASE_URL}/a/${teamADocId}`,
    });
    await sleep(600);
    assert.equal(
      await derek.evalJs(
        `document.getElementById("oa-frame")?.style.display === "block"`,
      ),
      false,
      "Revoked Derek must no longer auto-unlock team-a doc",
    );

    // Hinnes (separate key in team-a) opens team-a doc directly via the "Unlock with key" toggle -> ZERO password prompt!
    const hinnes = await openBrowser("hinnes");
    await hinnes.cdp.send("Page.navigate", {
      url: `${BASE_URL}/a/${teamADocId}`,
    });
    await hinnes.waitFor(
      `!!document.getElementById("oa-unlock-alt")`,
      "hinnes unlock card",
    );
    await hinnes.evalJs(`(() => {
      document.getElementById("oa-unlock-alt").click();
      document.getElementById("oa-password").value = ${JSON.stringify(hinnesKey)};
      document.getElementById("oa-form").requestSubmit();
    })()`);
    await hinnes.waitFor(
      `document.getElementById("oa-frame")?.style.display === "block"`,
      "hinnes unlocked team-a doc with her personal key",
    );
    const hinnesSrcdoc = await hinnes.evalJs(
      `document.getElementById("oa-frame").srcdoc`,
    );
    assert.ok(
      hinnesSrcdoc.includes("TOP_SECRET_TEAM_A_CONTENT"),
      "Hinnes should read decrypted Team A content after Derek's revocation",
    );
    // Reload to confirm Hinnes's saved key auto-unlocks with zero prompts.
    await hinnes.cdp.send("Page.reload", { ignoreCache: true });
    await hinnes.waitFor(
      `document.getElementById("oa-frame")?.style.display === "block"`,
      "hinnes auto-unlocked on reload",
    );
    console.log(
      "PASS 5/5: Revoking Derek immediately locks out Derek (401) while Hinnes keeps opening team-a docs smoothly.",
    );
    console.log("\nALL 5/5 TEAM KEYS HEADLESS CHROME E2E CHECKS PASSED!");
  } catch (err) {
    console.error("TEAM KEYS E2E FAILURE:", err);
    if (wranglerStderr) {
      console.error("wrangler stderr tail:\n", wranglerStderr.slice(-1000));
    }
    process.exitCode = 1;
  } finally {
    for (const b of chromes) {
      b.cdp.close();
      try {
        b.proc.kill("SIGTERM");
      } catch {}
    }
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
