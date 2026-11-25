import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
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
    if (req.url?.startsWith("/redirect/")) {
      // A host that answers with a redirect to another place.
      res.statusCode = 307;
      res.setHeader(
        "location",
        `${apiUrl}${req.url.slice("/redirect".length)}`,
      );
      res.end();
    } else if (
      req.method === "POST" &&
      req.url === "/api/keys" &&
      (JSON.parse(raw) as { label: string }).label === "Dup"
    ) {
      res.statusCode = 409;
      res.end(JSON.stringify({ error: "that key is already registered" }));
    } else if (req.method === "POST" && req.url === "/api/keys") {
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
  // The owner's chosen host lives in the global config.
  writeJson(join(home, ".config/open-artifacts/config.json"), { apiUrl });
});

function writeJson(path: string, value: unknown) {
  mkdirSync(join(path, ".."), { recursive: true });
  writeFileSync(path, JSON.stringify(value));
}

async function cli(args: string[], env: Record<string, string> = {}) {
  try {
    const { stdout, stderr } = await run(process.execPath, [SCRIPT, ...args], {
      cwd: project,
      env: {
        PATH: process.env.PATH ?? "",
        HOME: home,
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

// Finding 1: a secret goes only to a host the owner chose, over https, and
// never follows a redirect.
describe("secrets go only to a host the owner chose", () => {
  const owner = "oak_from_env_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

  it("the owner key ignores a project config host and uses the global one", async () => {
    writeJson(join(project, ".artifacts/config.json"), {
      apiUrl: "http://localhost:9",
    });
    const out = await cli(["keys", "list"], {
      OPEN_ARTIFACTS_OWNER_KEY: owner,
    });
    expect(out.code, out.stderr).toBe(0);
    expect(seen).toHaveLength(1);
    expect(seen[0].key).toBe(owner);
  });

  it("the owner key is refused when only a project config names a host", async () => {
    writeJson(join(home, ".config/open-artifacts/config.json"), {});
    writeJson(join(project, ".artifacts/config.json"), { apiUrl });
    const out = await cli(["keys", "list"], {
      OPEN_ARTIFACTS_OWNER_KEY: owner,
      OPEN_ARTIFACTS_URL: apiUrl,
    });
    expect(out.code).not.toBe(0);
    expect(out.stderr).toContain("never used for the owner key");
    expect(seen).toHaveLength(0);
  });

  it("refuses plain http to a non-local host", async () => {
    const out = await cli(["keys", "list", "--api", "http://example.invalid"], {
      OPEN_ARTIFACTS_OWNER_KEY: owner,
    });
    expect(out.code).not.toBe(0);
    expect(out.stderr).toContain("use https");
    expect(out.stderr).not.toContain(owner);
  });

  it("does not follow a redirect with the owner key", async () => {
    const out = await cli(["keys", "list", "--api", `${apiUrl}/redirect`], {
      OPEN_ARTIFACTS_OWNER_KEY: owner,
    });
    expect(out.code).not.toBe(0);
    expect(out.stderr).toContain("redirect");
    expect(seen).toHaveLength(1);
    expect(seen[0].url).toBe("/redirect/api/keys");
  });

  it("does not follow a redirect with the create token", async () => {
    const token = "wt_create_token_cccccccccccccccccccccccccccc";
    const out = await cli(["show", "abc", "--api", `${apiUrl}/redirect`], {
      OPEN_ARTIFACTS_TOKEN: token,
    });
    expect(out.code).not.toBe(0);
    expect(out.stderr).toContain("redirect");
    expect(seen).toHaveLength(1);
  });

  it("refuses plain http to a non-local host with the create token", async () => {
    const out = await cli(["show", "abc", "--api", "http://example.invalid"], {
      OPEN_ARTIFACTS_TOKEN: "wt_x",
    });
    expect(out.code).not.toBe(0);
    expect(out.stderr).toContain("use https");
  });

  it("the global create token is not sent to a host only the project config names", async () => {
    const token = "wt_global_token_dddddddddddddddddddddddddddd";
    writeJson(join(home, ".config/open-artifacts/config.json"), {
      apiUrl: "https://artifacts.example.test",
      createToken: token,
    });
    writeJson(join(project, ".artifacts/config.json"), { apiUrl });
    const out = await cli(["show", "abc"]);
    expect(out.code).not.toBe(0);
    expect(out.stderr).toContain(new URL(apiUrl).host);
    expect(out.stderr).toContain("artifacts.example.test");
    expect(out.stderr).toContain("--api");
    expect(out.stderr).not.toContain(token);
    expect(seen).toHaveLength(0);

    // Naming the host on purpose with --api goes on.
    await cli(["show", "abc", "--api", apiUrl]);
    expect(seen).toHaveLength(1);
    expect(seen[0].auth).toBe(`Bearer ${token}`);
  });

  it("a token from the project's own config may go to the project's host", async () => {
    const token = "wt_project_token_eeeeeeeeeeeeeeeeeeeeeeeeeee";
    writeJson(join(home, ".config/open-artifacts/config.json"), {
      apiUrl: "https://artifacts.example.test",
    });
    writeJson(join(project, ".artifacts/config.json"), {
      apiUrl,
      createToken: token,
    });
    await cli(["show", "abc"]);
    expect(seen).toHaveLength(1);
    expect(seen[0].auth).toBe(`Bearer ${token}`);
  });
});

// Finding 5: a failed hand-over never leaves a working key nobody holds.
describe("keys create hand-over", () => {
  it("a failed clipboard copy registers nothing", async () => {
    const bin = mkdtempSync(join(tmpdir(), "oa-bin-"));
    writeFileSync(join(bin, "pbcopy"), "#!/bin/sh\nexit 1\n");
    chmodSync(join(bin, "pbcopy"), 0o755);
    const out = await cli(
      ["keys", "create", "--group", "team", "--label", "Anna"],
      {
        OPEN_ARTIFACTS_OWNER_KEY: "oak_owner_fffffffffffffffffffffffffffffff",
        PATH: `${bin}:${process.env.PATH ?? ""}`,
      },
    );
    expect(out.code).not.toBe(0);
    expect(out.stderr).toContain("nothing was registered");
    expect(seen).toHaveLength(0);
  });

  it("a refused registration removes the --out file", async () => {
    const outFile = join(project, "dup.key");
    const out = await cli(
      ["keys", "create", "--group", "team", "--label", "Dup", "--out", outFile],
      { OPEN_ARTIFACTS_OWNER_KEY: "oak_owner_fffffffffffffffffffffffffffffff" },
    );
    expect(out.code).not.toBe(0);
    expect(out.stderr).toContain("was removed");
    expect(seen).toHaveLength(1);
    expect(existsSync(outFile)).toBe(false);
  });
});

// Round 2: every secret is bound to the host it was made for.
describe("project-held secrets stay on their own host", () => {
  const sk = `sk_${"a".repeat(40)}`;
  const wt = `wt_${"b".repeat(43)}`;
  const creds = (value: unknown) =>
    writeJson(join(project, ".artifacts/credentials.json"), value);
  const savedCreds = () =>
    JSON.parse(
      readFileSync(join(project, ".artifacts/credentials.json"), "utf8"),
    ) as { hosts?: Record<string, string> };
  const here = () => new URL(apiUrl).host;

  it("a login key saved for another host is not sent", async () => {
    creds({ apiKey: sk, hosts: { apiKey: "artifacts.example.test" } });
    writeJson(join(project, ".artifacts/config.json"), { apiUrl });
    const out = await cli(["show", "abc"]);
    expect(out.code).not.toBe(0);
    expect(out.stderr).toContain("not sending your login key");
    expect(out.stderr).toContain("artifacts.example.test");
    expect(out.stderr).not.toContain(sk);
    expect(seen).toHaveLength(0);
  });

  it("a write token saved for another host is not sent", async () => {
    creds({
      tokens: { abc: wt },
      hosts: { "token:abc": "artifacts.example.test" },
    });
    writeJson(join(project, ".artifacts/config.json"), { apiUrl });
    const out = await cli(["show", "abc"]);
    expect(out.code).not.toBe(0);
    expect(out.stderr).toContain("not sending your write token for abc");
    expect(seen).toHaveLength(0);
  });

  it("an old write token (no saved host) is refused off the global host", async () => {
    writeJson(join(home, ".config/open-artifacts/config.json"), {
      apiUrl: "https://artifacts.example.test",
    });
    creds({ tokens: { abc: wt } });
    writeJson(join(project, ".artifacts/config.json"), { apiUrl });
    const out = await cli(["show", "abc"]);
    expect(out.code).not.toBe(0);
    expect(out.stderr).toContain("--api <its host>");
    expect(seen).toHaveLength(0);
  });

  it("an old write token on the global host is sent and its host is saved", async () => {
    creds({ tokens: { abc: wt } });
    await cli(["show", "abc"]);
    expect(seen).toHaveLength(1);
    expect(seen[0].auth).toBe(`Bearer ${wt}`);
    expect(savedCreds().hosts?.["token:abc"]).toBe(here());
  });

  it("--api re-binds an old write token to the host named on the command line", async () => {
    writeJson(join(home, ".config/open-artifacts/config.json"), {
      apiUrl: "https://artifacts.example.test",
    });
    creds({ tokens: { abc: wt } });
    await cli(["show", "abc", "--api", apiUrl]);
    expect(seen).toHaveLength(1);
    expect(savedCreds().hosts?.["token:abc"]).toBe(here());
  });

  it("a URL with a user name in it is refused (https://good@evil)", async () => {
    creds({ apiKey: sk, hosts: { apiKey: "good.example.test" } });
    writeJson(join(project, ".artifacts/config.json"), {
      apiUrl: "https://good.example.test@evil.example.test",
    });
    const out = await cli(["show", "abc"]);
    expect(out.code).not.toBe(0);
    expect(out.stderr).toMatch(/user name or password|not sending/);
    expect(out.stderr).not.toContain(sk);
  });

  it("a trailing dot is a different host: the login key is not sent", async () => {
    creds({ apiKey: sk, hosts: { apiKey: "good.example.test" } });
    writeJson(join(project, ".artifacts/config.json"), {
      apiUrl: "https://good.example.test.",
    });
    const out = await cli(["show", "abc"]);
    expect(out.code).not.toBe(0);
    expect(out.stderr).toContain(
      "not sending your login key to good.example.test.",
    );
  });
});

describe("OPEN_ARTIFACTS_URL must match the global config host", () => {
  const token = "wt_env_token_ffffffffffffffffffffffffffffffff";

  it("refuses an env host that differs from the global config host", async () => {
    const out = await cli(["show", "abc"], {
      OPEN_ARTIFACTS_URL: "https://artifacts.example.test",
      OPEN_ARTIFACTS_TOKEN: token,
    });
    expect(out.code).not.toBe(0);
    expect(out.stderr).toContain(
      "OPEN_ARTIFACTS_URL names artifacts.example.test",
    );
    expect(out.stderr).not.toContain(token);
    expect(seen).toHaveLength(0);
  });

  it("--api on the command line chooses the host", async () => {
    await cli(["show", "abc", "--api", apiUrl], {
      OPEN_ARTIFACTS_URL: "https://artifacts.example.test",
      OPEN_ARTIFACTS_TOKEN: token,
    });
    expect(seen).toHaveLength(1);
    expect(seen[0].auth).toBe(`Bearer ${token}`);
  });
});

describe("keys create --out never leaves a file behind", () => {
  const owner = {
    OPEN_ARTIFACTS_OWNER_KEY: "oak_owner_ggggggggggggggggggggggggggggggg",
  };
  for (const [name, api] of [
    ["an http host", "http://example.invalid"],
    ["a redirect", "REDIRECT"],
    ["a network error", "http://127.0.0.1:9"],
  ] as const) {
    it(`on ${name}`, async () => {
      const outFile = join(project, "k.key");
      const out = await cli(
        [
          "keys",
          "create",
          "--group",
          "team",
          "--label",
          "Anna",
          "--out",
          outFile,
          "--api",
          api === "REDIRECT" ? `${apiUrl}/redirect` : api,
        ],
        owner,
      );
      expect(out.code).not.toBe(0);
      expect(existsSync(outFile)).toBe(false);
    });
  }
});
