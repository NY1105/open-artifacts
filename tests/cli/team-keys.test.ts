import { execFile } from "node:child_process";
import { webcrypto } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const execFileAsync = promisify(execFile);
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const SCRIPT = join(ROOT, "skills/using-open-artifacts/scripts/artifact.mjs");

const OWNER_KEY = "oak_cli_assign_owner_key_0123456789abcdef0123";
const toB64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64");

async function makeOwnerWrap(rawKey: Uint8Array<ArrayBuffer>, saltB64: string) {
  const te = new TextEncoder();
  const ikm = await webcrypto.subtle.importKey(
    "raw",
    te.encode(OWNER_KEY),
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
    ikm,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const wrapped = await webcrypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: te.encode(saltB64) },
    wrapKey,
    rawKey,
  );
  return {
    iv: toB64(iv),
    key: toB64(new Uint8Array(wrapped)),
  };
}

describe("CLI: keys assign", () => {
  let tmpDir: string;
  let apiUrl: string;
  let server: ReturnType<typeof createServer>;
  let rawPageKeyB64: string;
  const patches: Record<string, unknown>[] = [];

  beforeAll(async () => {
    tmpDir = mkdtempSync(join(tmpdir(), "oa-cli-team-"));
    const rawPageKey = webcrypto.getRandomValues(new Uint8Array(32));
    rawPageKeyB64 = toB64(rawPageKey);
    const saltB64 = toB64(webcrypto.getRandomValues(new Uint8Array(16)));
    const ownerWrap = await makeOwnerWrap(rawPageKey, saltB64);

    server = createServer(async (req, res) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      if (req.method === "GET" && url.pathname === "/api/key") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ role: "owner" }));
        return;
      }
      if (req.method === "GET" && url.pathname === "/api/artifacts/doc1") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            id: "doc1",
            version: 2,
            encrypted: true,
            visibility: "public",
          }),
        );
        return;
      }
      if (req.method === "GET" && url.pathname === "/api/artifacts/doc1/raw") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            alg: "AES-256-GCM",
            kdf: "PBKDF2-SHA256",
            iterations: 100000,
            salt: saltB64,
            iv: toB64(webcrypto.getRandomValues(new Uint8Array(12))),
            ciphertext: "AAAA",
            ownerWrap,
          }),
        );
        return;
      }
      if (req.method === "PATCH" && url.pathname === "/api/artifacts/doc1") {
        const chunks: Buffer[] = [];
        for await (const ch of req) chunks.push(ch as Buffer);
        const body = JSON.parse(
          Buffer.concat(chunks).toString("utf8"),
        ) as Record<string, unknown>;
        patches.push(body);
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            id: "doc1",
            visibility: body.visibility ?? "public",
            orgId: body.orgId ?? null,
            ...(body.teamKey ? { teamKey: true } : {}),
          }),
        );
        return;
      }
      res.writeHead(404, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "not found" }));
    });
    await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
    const addr = server.address();
    if (!addr || typeof addr === "string") throw new Error("no server addr");
    apiUrl = `http://127.0.0.1:${addr.port}`;

    mkdirSync(join(tmpDir, ".config/open-artifacts"), { recursive: true });
    writeFileSync(
      join(tmpDir, ".config/open-artifacts/owner-key-host"),
      `${apiUrl}\n`,
    );
  });

  afterAll(async () => {
    await new Promise<void>((done) => server.close(() => done()));
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it("unwraps ownerWrap locally and sends teamKey + orgId on PATCH, and supports --group none", async () => {
    const res1 = await execFileAsync(
      process.execPath,
      [SCRIPT, "keys", "assign", "doc1", "--group", "datax"],
      {
        cwd: tmpDir,
        env: {
          PATH: process.env.PATH ?? "",
          HOME: tmpDir,
          OPEN_ARTIFACTS_OWNER_KEY: OWNER_KEY,
        },
      },
    );
    expect(res1.stdout).toContain(
      'assigned doc1 to team "datax" (team key sealed)',
    );
    expect(patches[0]).toMatchObject({
      orgId: "datax",
      visibility: "public",
      teamKey: rawPageKeyB64,
      version: 2,
    });

    const res2 = await execFileAsync(
      process.execPath,
      [SCRIPT, "keys", "assign", "doc1", "--group", "none"],
      {
        cwd: tmpDir,
        env: {
          PATH: process.env.PATH ?? "",
          HOME: tmpDir,
          OPEN_ARTIFACTS_OWNER_KEY: OWNER_KEY,
        },
      },
    );
    expect(res2.stdout).toContain("removed team assignment from doc1");
    expect(patches[1]).toEqual({ orgId: null, visibility: "public" });
  });
});
