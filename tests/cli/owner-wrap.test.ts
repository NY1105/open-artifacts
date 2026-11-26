import { execFile } from "node:child_process";
import { randomBytes, webcrypto } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { viewerOwnerDecrypt } from "./owner-decrypt.js";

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
const pages: Record<string, Awaited<ReturnType<typeof encrypt>>> = {};

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((done) => {
    let data = "";
    req.on("data", (chunk) => (data += chunk));
    req.on("end", () => done(data));
  });
}

beforeAll(async () => {
  pages.p1 = await encrypt(PAGE_TEXT, PASSWORD);
  pages.p2 = await encrypt(PAGE_TEXT, PASSWORD);
  server = createServer(async (req, res) => {
    const raw = await readBody(req);
    res.setHeader("content-type", "application/json");
    const ok = req.headers["x-oa-key"] === OWNER;
    const m = req.url?.match(/^\/api\/artifacts\/(\w+)(\/raw\?v=3)?$/);
    const page = m ? pages[m[1]] : undefined;
    if (!ok || !m || !page) {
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

async function wrap(...extra: string[]) {
  const out = await run(
    process.execPath,
    [SCRIPT, "keys", "wrap-passwords", "--credentials", credentials, ...extra],
    {
      cwd: home,
      env: { ...process.env, HOME: home, OPEN_ARTIFACTS_OWNER_KEY: "" },
    },
  );
  const text = out.stdout + out.stderr;
  for (const secret of [OWNER, PASSWORD, WRONG])
    expect(text).not.toContain(secret);
  return text;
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
    expect(patches[0].key).toBe(OWNER);
    const { ownerWrap, version } = patches[0].body as {
      ownerWrap: { iv: string; key: string };
      version: number;
    };
    expect(version).toBe(3);
    const envelope = { ...pages.p1, ownerWrap };
    // The owner opens the password page without the password.
    expect(await viewerOwnerDecrypt(envelope, OWNER)).toBe(PAGE_TEXT);
    // A viewer key cannot; the page keeps its password box.
    await expect(viewerOwnerDecrypt(envelope, VIEWER)).rejects.toThrow();
    // No saved key, or no ownerWrap: nothing is tried.
    expect(await viewerOwnerDecrypt(envelope, null)).toBeNull();
    expect(await viewerOwnerDecrypt(pages.p1, OWNER)).toBeNull();
    // The wrap is bound to its own page: moved to another page it fails.
    await expect(
      viewerOwnerDecrypt({ ...pages.p2, ownerWrap }, OWNER),
    ).rejects.toThrow();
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
});
