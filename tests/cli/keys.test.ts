import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { createServer, type IncomingMessage, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";

// tests/features/keys.feature — "The owner manages keys from the CLI".
const SCRIPT = resolve(
  __dirname,
  "../../skills/using-open-artifacts/scripts/artifact.mjs",
);
const run = promisify(execFile);
const sha = (value: string) => createHash("sha256").update(value).digest("hex");

type Seen = {
  method: string;
  url: string;
  key: string | undefined;
  auth: string | undefined;
  body: unknown;
};
let server: Server;
let apiUrl = "";
let seen: Seen[] = [];

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((done) => {
    let data = "";
    req.on("data", (chunk) => (data += chunk));
    req.on("end", () => done(data));
  });
}

beforeAll(async () => {
  server = createServer(async (req, res) => {
    const raw = await readBody(req);
    seen.push({
      method: req.method ?? "",
      url: req.url ?? "",
      key: req.headers["x-oa-key"] as string | undefined,
      auth: req.headers.authorization,
      body: raw ? JSON.parse(raw) : undefined,
    });
    res.setHeader("content-type", "application/json");
    if (req.method === "POST" && req.url === "/api/keys") {
      res.statusCode = 201;
      res.end(
        JSON.stringify({
          id: "k1",
          label: "Anna",
          role: "viewer",
          groups: ["team"],
          createdAt: "2026-11-25T00:00:00Z",
          revokedAt: null,
        }),
      );
    } else if (req.method === "GET" && req.url === "/api/keys") {
      res.end(
        JSON.stringify({
          keys: [
            {
              id: "k1",
              label: "Anna",
              role: "viewer",
              groups: ["team"],
              createdAt: "2026-11-25T00:00:00Z",
              revokedAt: null,
            },
          ],
        }),
      );
    } else if (req.method === "DELETE" && req.url === "/api/keys/k1") {
      res.end(JSON.stringify({ ok: true }));
    } else {
      res.statusCode = 404;
      res.end("{}");
    }
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  const address = server.address();
  apiUrl = `http://127.0.0.1:${typeof address === "object" && address ? address.port : 0}`;
});
afterAll(() => server.close());

let home = "";
let project = "";
beforeEach(() => {
  seen = [];
  home = mkdtempSync(join(tmpdir(), "oa-keys-home-"));
  project = mkdtempSync(join(tmpdir(), "oa-keys-proj-"));
});

async function cli(args: string[], env: Record<string, string> = {}) {
  try {
    const { stdout, stderr } = await run(process.execPath, [SCRIPT, ...args], {
      cwd: project,
      env: {
        PATH: process.env.PATH ?? "",
        HOME: home,
        OPEN_ARTIFACTS_URL: apiUrl,
        ...env,
      },
    });
    return { stdout, stderr, code: 0 };
  } catch (error) {
    const failed = error as { stdout: string; stderr: string; code: number };
    return { stdout: failed.stdout, stderr: failed.stderr, code: failed.code };
  }
}

const ownerFile = () => join(home, ".config/open-artifacts/owner-key");

describe("artifact.mjs keys", () => {
  it("owner-init writes the owner key to a 0600 file and prints only its hash", async () => {
    const out = await cli(["keys", "owner-init"]);
    expect(out.code).toBe(0);
    const key = readFileSync(ownerFile(), "utf8").trim();
    expect(key).toMatch(/^oak_[A-Za-z0-9_-]{40,}$/);
    expect(statSync(ownerFile()).mode & 0o777).toBe(0o600);
    expect(out.stdout).toContain(sha(key));
    expect(out.stdout).toContain("wrangler secret put OWNER_KEY_SHA256");
    expect(out.stdout + out.stderr).not.toContain(key);
    expect(seen).toHaveLength(0);

    const again = await cli(["keys", "owner-init"]);
    expect(again.code).not.toBe(0);
    expect(readFileSync(ownerFile(), "utf8").trim()).toBe(key);
  });

  it("create sends only the hash, signs with the owner key, and writes the value to a 0600 file", async () => {
    await cli(["keys", "owner-init"]);
    const owner = readFileSync(ownerFile(), "utf8").trim();
    const outFile = join(project, "anna.key");
    const out = await cli([
      "keys",
      "create",
      "--group",
      "team,client-a",
      "--label",
      "Anna",
      "--out",
      outFile,
    ]);
    expect(out.code, out.stderr).toBe(0);
    const value = readFileSync(outFile, "utf8").trim();
    expect(value).toMatch(/^oak_/);
    expect(value).not.toBe(owner);
    expect(statSync(outFile).mode & 0o777).toBe(0o600);
    expect(seen).toHaveLength(1);
    expect(seen[0]).toMatchObject({
      method: "POST",
      url: "/api/keys",
      key: owner,
      auth: undefined,
    });
    expect(seen[0].body).toEqual({
      label: "Anna",
      groups: ["team", "client-a"],
      keyHash: sha(value),
    });
    expect(out.stdout + out.stderr).not.toContain(value);
    expect(out.stdout + out.stderr).not.toContain(owner);
  });

  it("create refuses to overwrite an existing file and refuses without an owner key", async () => {
    const outFile = join(project, "x.key");
    const noOwner = await cli([
      "keys",
      "create",
      "--group",
      "team",
      "--label",
      "A",
      "--out",
      outFile,
    ]);
    expect(noOwner.code).not.toBe(0);
    expect(noOwner.stderr).toContain("owner key");
    expect(seen).toHaveLength(0);
    expect(existsSync(outFile)).toBe(false);

    await cli(["keys", "owner-init"]);
    writeFileSync(outFile, "keep me");
    const clash = await cli([
      "keys",
      "create",
      "--group",
      "team",
      "--label",
      "A",
      "--out",
      outFile,
    ]);
    expect(clash.code).not.toBe(0);
    expect(readFileSync(outFile, "utf8")).toBe("keep me");
    expect(seen).toHaveLength(0);
  });

  it("the owner key can also come from OPEN_ARTIFACTS_OWNER_KEY", async () => {
    const owner = "oak_from_env_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const out = await cli(["keys", "list"], {
      OPEN_ARTIFACTS_OWNER_KEY: owner,
    });
    expect(out.code, out.stderr).toBe(0);
    expect(seen[0]).toMatchObject({
      method: "GET",
      url: "/api/keys",
      key: owner,
    });
    expect(out.stdout).toContain("k1");
    expect(out.stdout).toContain("Anna");
    expect(out.stdout).not.toContain(owner);
  });

  it("revoke deletes by id", async () => {
    await cli(["keys", "owner-init"]);
    const out = await cli(["keys", "revoke", "k1"]);
    expect(out.code, out.stderr).toBe(0);
    expect(seen[0]).toMatchObject({ method: "DELETE", url: "/api/keys/k1" });
  });
});
