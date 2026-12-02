import { execFile } from "node:child_process";
import { createHash, randomBytes, webcrypto } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import {
  directoryOpenPassword,
  unlockLinkPassword,
  viewerHeaderKey,
  viewerOwnerDecrypt,
} from "./owner-decrypt.js";

// tests/features/keys.feature — "The owner key opens password pages".
const SCRIPT = resolve(
  __dirname,
  "../../skills/using-open-artifacts/scripts/artifact.mjs",
);
const run = promisify(execFile);
const rand = (tag: string) => `${tag}_${randomBytes(16).toString("hex")}`;
const OWNER = `oak_${rand("owner")}`;
const VIEWER = `oak_${rand("viewer")}`;
const PASSWORD = rand("pw");
const WRONG = rand("pw-wrong");
const PAGE_TEXT = "<p>the locked page</p>";
const b64 = (bytes: ArrayBuffer | Uint8Array) =>
  Buffer.from(bytes as Uint8Array).toString("base64");

async function encrypt(plaintext: string, password: string) {
  const salt = webcrypto.getRandomValues(new Uint8Array(16));
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const base = await webcrypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  const iterations = 1000; // the mock server does not enforce the minimum
  const key = await webcrypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );
  const ciphertext = await webcrypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    new TextEncoder().encode(plaintext),
  );
  return {
    alg: "AES-GCM",
    kdf: "PBKDF2-SHA256",
    iterations,
    salt: b64(salt),
    iv: b64(iv),
    ciphertext: b64(ciphertext),
  };
}

type Patch = {
  url: string;
  key: string | undefined;
  body: Record<string, unknown>;
};
let server: Server;
let apiUrl = "";
let patches: Patch[] = [];
// Which owner key the mock server knows: "header" after owner-migrate (an
// owner record for the header key), "raw" before (the OWNER_KEY_SHA256 secret).
let knows: "header" | "raw" = "header";
let sentKeys: string[] = [];
let posts: Patch[] = [];
let OWNER_H = "";
const pages: Record<string, Awaited<ReturnType<typeof encrypt>>> = {};

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((done) => {
    let data = "";
    req.on("data", (chunk) => (data += chunk));
    req.on("end", () => done(data));
  });
}

beforeAll(async () => {
  OWNER_H = await ownerHeader(OWNER);
  pages.p1 = await encrypt(PAGE_TEXT, PASSWORD);
  pages.p2 = await encrypt(PAGE_TEXT, PASSWORD);
  server = createServer(async (req, res) => {
    const raw = await readBody(req);
    res.setHeader("content-type", "application/json");
    const sent = req.headers["x-oa-key"] as string;
    sentKeys.push(sent);
    const ok = sent === (knows === "header" ? OWNER_H : OWNER);
    const m = req.url?.match(/^\/api\/artifacts\/(\w+)(\/raw\?v=3)?$/);
    const page = m ? pages[m[1]] : undefined;
    if (!ok) {
      res.statusCode = 401;
      res.end(JSON.stringify({ error: "no valid key" }));
    } else if (req.url === "/api/key") {
      res.end(JSON.stringify({ role: "owner" }));
    } else if (req.method === "POST" && req.url === "/api/keys") {
      posts.push({ url: req.url, key: sent, body: JSON.parse(raw) });
      res.statusCode = 201;
      res.end(JSON.stringify({ id: "kown", role: "owner" }));
    } else if (!m || !page) {
      res.statusCode = 404;
      res.end("{}");
    } else if (req.method === "PATCH") {
      patches.push({
        url: req.url ?? "",
        key: req.headers["x-oa-key"] as string,
        body: JSON.parse(raw),
      });
      res.end(JSON.stringify({ ownerWrap: true }));
    } else if (m[2]) {
      res.end(JSON.stringify(page));
    } else {
      res.end(JSON.stringify({ id: m[1], encrypted: true, version: 3 }));
    }
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  const address = server.address();
  apiUrl = `http://127.0.0.1:${typeof address === "object" && address ? address.port : 0}`;
});
afterAll(() => server.close());

let home = "";
let credentials = "";
beforeEach(() => {
  patches = [];
  posts = [];
  sentKeys = [];
  knows = "header";
  home = mkdtempSync(join(tmpdir(), "oa-wrap-home-"));
  const config = join(home, ".config/open-artifacts");
  mkdirSync(config, { recursive: true });
  writeFileSync(join(config, "owner-key"), `${OWNER}\n`, { mode: 0o600 });
  writeFileSync(join(config, "owner-key-host"), `${apiUrl}\n`, { mode: 0o600 });
  credentials = join(home, "credentials.json");
  writeFileSync(
    credentials,
    JSON.stringify({ passwords: { p1: PASSWORD, p2: WRONG, p3: PASSWORD } }),
    { mode: 0o600 },
  );
});
afterAll(() => rmSync(home, { recursive: true, force: true }));

async function cli(args: string[]) {
  const out = await run(process.execPath, [SCRIPT, ...args], {
    cwd: home,
    env: { ...process.env, HOME: home, OPEN_ARTIFACTS_OWNER_KEY: "" },
  }).catch((e: { stdout: string; stderr: string; code: number }) => e);
  const text = out.stdout + out.stderr;
  for (const secret of [OWNER, OWNER_H, PASSWORD, WRONG])
    expect(text).not.toContain(secret);
  return { text, code: (out as { code?: number }).code ?? 0 };
}
const wrap = async (...extra: string[]) =>
  (
    await cli([
      "keys",
      "wrap-passwords",
      "--credentials",
      credentials,
      ...extra,
    ])
  ).text;

// Same HKDF as src/keys.ts ownerHeaderKey.
async function ownerHeader(raw: string) {
  const te = new TextEncoder();
  const ikm = await webcrypto.subtle.importKey(
    "raw",
    te.encode(raw),
    "HKDF",
    false,
    ["deriveBits"],
  );
  const bits = await webcrypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: te.encode("open-artifacts"),
      info: te.encode("oa-owner-header-v1"),
    },
    ikm,
    256,
  );
  return `oah_${Buffer.from(bits).toString("base64url")}`;
}

describe("keys wrap-passwords", () => {
  it("dry run checks each password and writes nothing", async () => {
    const text = await wrap();
    expect(patches).toHaveLength(0);
    expect(text).toContain("p1\tready");
    expect(text).toContain("p2\tskipped: the saved password does not open it");
    expect(text).toContain("p3\tskipped: not found or not a password page");
    expect(text).toContain("pages: 3; ready 1 (dry run; add --apply to write)");
  });

  it("--apply adds an ownerWrap the owner's browser opens and a viewer's cannot", async () => {
    const text = await wrap("--apply");
    expect(text).toContain("p1\twrapped (v3)");
    expect(text).toContain("wrapped 1");
    expect(patches).toHaveLength(1);
    expect(patches[0].url).toBe("/api/artifacts/p1");
    // The header key, never the raw owner key, once the server knows it.
    expect(patches[0].key).toBe(OWNER_H);
    expect(sentKeys).not.toContain(OWNER);
    const { ownerWrap, ownerPassword, version } = patches[0].body as {
      ownerWrap: { iv: string; key: string };
      ownerPassword: { iv: string; data: string };
      version: number;
    };
    expect(version).toBe(3);
    // The password copy opens in the directory for the owner only.
    expect(JSON.stringify(patches[0].body)).not.toContain(PASSWORD);
    expect(await directoryOpenPassword(ownerPassword, OWNER)).toBe(PASSWORD);
    await expect(
      directoryOpenPassword(ownerPassword, VIEWER),
    ).rejects.toThrow();
    await expect(directoryOpenPassword(ownerPassword, null)).rejects.toThrow();
    const envelope = { ...pages.p1, ownerWrap };
    // The owner opens the password page without the password.
    expect(await viewerOwnerDecrypt(envelope, OWNER)).toBe(PAGE_TEXT);
    // A viewer key cannot; the page keeps its password box.
    await expect(viewerOwnerDecrypt(envelope, VIEWER)).rejects.toThrow();
    // No saved key, or no ownerWrap: nothing is tried.
    expect(await viewerOwnerDecrypt(envelope, null)).toBeNull();
    expect(await viewerOwnerDecrypt(pages.p1, OWNER)).toBeNull();
    // The header key cannot open the wrap: it is a different HKDF output.
    expect(await viewerOwnerDecrypt(envelope, OWNER_H)).toBeNull();
    await expect(
      viewerOwnerDecrypt(envelope, OWNER_H.slice(4)),
    ).rejects.toThrow();
    // The wrap is bound to its own page: moved to another page it fails.
    await expect(
      viewerOwnerDecrypt({ ...pages.p2, ownerWrap }, OWNER),
    ).rejects.toThrow();
  });

  it("tries every saved password for a page and keeps the one that opens it", async () => {
    const other = join(home, "other-credentials.json");
    writeFileSync(other, JSON.stringify({ passwords: { p2: PASSWORD } }), {
      mode: 0o600,
    });
    const text = (
      await cli([
        "keys",
        "wrap-passwords",
        "--credentials",
        `${credentials},${other}`,
        "--apply",
      ])
    ).text;
    expect(text).toContain("p2\twrapped (v3)");
    expect(text).toContain("wrapped 2");
    const p2 = patches.find((p) => p.url === "/api/artifacts/p2");
    const body = p2?.body as { ownerPassword: { iv: string; data: string } };
    const copy = body.ownerPassword;
    expect(await directoryOpenPassword(copy, OWNER)).toBe(PASSWORD);
  });

  it("needs --credentials and never reads a default file", async () => {
    const out = await run(
      process.execPath,
      [SCRIPT, "keys", "wrap-passwords"],
      {
        cwd: home,
        env: { ...process.env, HOME: home },
      },
    ).catch((e: { stderr: string }) => e);
    expect((out as { stderr: string }).stderr).toContain(
      "keys wrap-passwords needs --credentials",
    );
    expect(patches).toHaveLength(0);
  });

  it("before owner-migrate it sends the raw key only after the header key gets 401", async () => {
    knows = "raw";
    const text = await wrap("--apply");
    expect(text).toContain("wrapped 1");
    expect(sentKeys[0]).toBe(OWNER_H);
    expect(sentKeys[1]).toBe(OWNER);
    expect(patches[0].key).toBe(OWNER);
  });

  it("reports a broken credentials file by name only, never its text", async () => {
    const fake = "FAKE_pw_should_never_print_7731";
    writeFileSync(credentials, `{"passwords":{"p1":"${fake}",`);
    const out = await cli([
      "keys",
      "wrap-passwords",
      "--credentials",
      credentials,
    ]);
    expect(out.code).toBe(1);
    expect(out.text).toContain(`${credentials} is not valid JSON`);
    expect(out.text).not.toContain(fake);
    expect(out.text).not.toContain("FAKE");
    expect(patches).toHaveLength(0);
  });
});

describe("a share link with the password in the fragment", () => {
  it("reads #pw=, decodes it and removes it from the address bar", async () => {
    const pw = "dummy pw/&#=ü";
    const read = await unlockLinkPassword(`#pw=${encodeURIComponent(pw)}`);
    expect(read).toEqual({ password: pw, url: "/a/AAAAAAAAAAAA?v=2" });
  });

  it("leaves any other fragment alone", async () => {
    for (const hash of ["", "#intro", "#pwx=1", "#section-pw=1"]) {
      expect(await unlockLinkPassword(hash)).toEqual({
        password: null,
        url: `/a/AAAAAAAAAAAA?v=2${hash}`,
      });
    }
  });

  it("strips a broken #pw= but tries nothing", async () => {
    expect(await unlockLinkPassword("#pw=%E0%A4%A")).toEqual({
      password: null,
      url: "/a/AAAAAAAAAAAA?v=2",
    });
  });
});

describe("keys owner-migrate", () => {
  it("registers the header key, sent with the raw key the secret still knows", async () => {
    knows = "raw";
    const out = await cli(["keys", "owner-migrate"]);
    expect(out.code).toBe(0);
    expect(posts).toHaveLength(1);
    expect(posts[0].key).toBe(OWNER);
    expect(posts[0].body).toEqual({
      label: "owner",
      role: "owner",
      keyHash: createHash("sha256").update(OWNER_H).digest("hex"),
    });
    expect(JSON.stringify(posts[0].body)).not.toContain(OWNER);
  });
});

describe("the header key", () => {
  it("is the same in the CLI, the browser and the server (test vector)", async () => {
    const vector = "oah_21J10HREULhqKbrWNVt6_HxErfSSY449G_PuBHzB8oA";
    expect(await ownerHeader("oak_test_vector")).toBe(vector);
    expect(await viewerHeaderKey("oak_test_vector")).toBe(vector);
    expect(await viewerHeaderKey(OWNER)).toBe(OWNER_H);
  });
});
