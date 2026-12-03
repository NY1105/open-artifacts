import { execFile } from "node:child_process";
import { webcrypto } from "node:crypto";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";

const SCRIPT = resolve(
  __dirname,
  "../../skills/using-open-artifacts/scripts/artifact.mjs",
);
const SKILL_DIR = resolve(__dirname, "../../skills/using-open-artifacts");
const run = promisify(execFile);

const DUMMY_CREATE_TOKEN = "oa_dummy_create_token_9f8e7d6c5b4a3210";
const DUMMY_ENV_TOKEN = "oa_dummy_env_token_1122334455667788";
const DUMMY_OWNER_KEY = "oak_dummy_owner_key_aaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DUMMY_API_KEY = "sk_dummy_api_key_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const DUMMY_WRITE_TOKEN = "wt_dummy_write_token_cccccccccccccccccccccccccc";
const DUMMY_CHANNEL_TOKEN = "ch_dummy_channel_token_dddddddddddddddddddddddd";
const DUMMY_PASSWORD = "dummy-artifact-password-9999";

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

let server: Server;
let apiUrl = "";
let closedPortUrl = "";

beforeAll(async () => {
  // Reserve and immediately close a loopback server to get a guaranteed
  // refused port for network-error regression tests.
  const tempServer = createServer();
  await new Promise<void>((done) => tempServer.listen(0, "127.0.0.1", done));
  const tempAddr = tempServer.address();
  if (tempAddr && typeof tempAddr !== "string") {
    closedPortUrl = `http://127.0.0.1:${tempAddr.port}`;
  }
  await new Promise<void>((done) => tempServer.close(() => done()));

  server = createServer((req, res) => {
    const auth = req.headers.authorization ?? "";
    const oaKey = (req.headers["x-oa-key"] as string | undefined) ?? "";

    // Echo credentials back in 401/500 responses to prove the CLI scrubs them.
    if (req.url === "/api/key") {
      res.statusCode = 200;
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify({ role: "owner" }));
      return;
    }
    if (req.url === "/api/artifacts" && req.method === "POST") {
      res.statusCode = 401;
      res.setHeader("content-type", "application/json");
      res.end(
        JSON.stringify({
          error: `unauthorized header Authorization: ${auth} token=${DUMMY_CREATE_TOKEN}`,
        }),
      );
      return;
    }
    if (req.url === "/api/me") {
      res.statusCode = 401;
      res.setHeader("content-type", "text/plain");
      res.end(`bad bearer ${auth}`);
      return;
    }
    if (req.url === "/api/keys") {
      res.statusCode = 500;
      res.setHeader("content-type", "application/json");
      res.end(
        JSON.stringify({
          error: `failed with X-OA-Key: ${oaKey} and raw ${DUMMY_OWNER_KEY}`,
        }),
      );
      return;
    }
    if (req.url?.startsWith("/api/artifacts/art123456789/state/")) {
      res.statusCode = 401;
      res.setHeader("content-type", "application/json");
      res.end(
        JSON.stringify({
          error: `invalid write token ${auth} (${DUMMY_WRITE_TOKEN})`,
        }),
      );
      return;
    }
    if (req.url?.startsWith("/api/artifacts/art123456789/live/poll")) {
      res.statusCode = 401;
      res.setHeader("content-type", "application/json");
      res.end(
        JSON.stringify({
          error: `rejected ${auth} apiKey=${DUMMY_API_KEY}`,
        }),
      );
      return;
    }
    if (req.url?.startsWith("/api/artifacts/art123456789")) {
      res.statusCode = 401;
      res.setHeader("content-type", "application/json");
      res.end(
        JSON.stringify({
          error: `unauthorized ${auth} (${DUMMY_WRITE_TOKEN})`,
        }),
      );
      return;
    }
    res.statusCode = 404;
    res.end(JSON.stringify({ error: "not found" }));
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  const addr = server.address();
  if (addr && typeof addr !== "string") {
    apiUrl = `http://127.0.0.1:${addr.port}`;
  }
});

afterAll(() => {
  server.close();
});

let home = "";
let project = "";

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "oa-redact-home-"));
  project = mkdtempSync(join(tmpdir(), "oa-redact-proj-"));
});

const writeJson = (path: string, value: unknown) => {
  mkdirSync(join(path, ".."), { recursive: true });
  writeFileSync(path, JSON.stringify(value, null, 2));
};

function writeValidRecipe(dir: string) {
  const recipePath = join(dir, ".artifacts/recipes/demo.recipe.json");
  const fragDir = join(dir, ".artifacts/fragments/demo");
  mkdirSync(fragDir, { recursive: true });
  writeFileSync(
    join(fragDir, "body.md"),
    "# Demo\n\nSynthetic test content.\n",
  );
  writeJson(recipePath, {
    version: 1,
    artifact: {
      title: "Demo",
      description: "Synthetic test",
      favicon: "📄",
      format: "markdown",
      level: 1,
      canvas: false,
      channel: null,
      scope: null,
      watch: [],
      local: false,
      autoUpdate: false,
    },
    document: {
      language: "en",
      theme: null,
      fragments: { body: ["../fragments/demo/body.md"] },
    },
    security: { encrypted: false, passwordCredential: null },
    build: { strategy: "auto" },
  });
  return ".artifacts/recipes/demo.recipe.json";
}

async function cli(
  args: string[],
  env: Record<string, string | undefined> = {},
) {
  const mergedEnv: Record<string, string | undefined> = {
    ...process.env,
    HOME: home,
    OPEN_ARTIFACTS_URL: undefined,
    OPEN_ARTIFACTS_TOKEN: undefined,
    OPEN_ARTIFACTS_API_KEY: undefined,
    OPEN_ARTIFACTS_OWNER_KEY: undefined,
    ...env,
  };
  for (const [k, v] of Object.entries(mergedEnv)) {
    if (v === undefined) delete mergedEnv[k];
  }
  try {
    const out = await run(process.execPath, [SCRIPT, ...args], {
      cwd: project,
      env: mergedEnv as NodeJS.ProcessEnv,
    });
    return { code: 0, stdout: out.stdout, stderr: out.stderr };
  } catch (err) {
    const e = err as { code?: number; stdout?: string; stderr?: string };
    return {
      code: e.code ?? 1,
      stdout: e.stdout ?? "",
      stderr: e.stderr ?? "",
    };
  }
}

describe("CLI never prints create tokens, owner keys, or credentials", () => {
  it("config command reports setup status without ever printing secret values", async () => {
    const configDir = join(home, ".config/open-artifacts");
    mkdirSync(configDir, { recursive: true });
    writeJson(join(configDir, "config.json"), {
      apiUrl,
      createToken: DUMMY_CREATE_TOKEN,
    });
    writeFileSync(join(configDir, "owner-key"), `${DUMMY_OWNER_KEY}\n`, {
      mode: 0o600,
    });
    writeFileSync(join(configDir, "owner-key-host"), `${apiUrl}\n`, {
      mode: 0o600,
    });
    writeJson(join(project, ".artifacts/credentials.json"), {
      apiKey: DUMMY_API_KEY,
      tokens: { art123456789: DUMMY_WRITE_TOKEN },
      channels: { demo: DUMMY_CHANNEL_TOKEN },
      passwords: { art123456789: DUMMY_PASSWORD },
      hosts: { apiKey: new URL(apiUrl).host },
    });

    const out = await cli(["config"]);
    expect(out.code, out.stderr).toBe(0);
    const combined = out.stdout + out.stderr;
    for (const secret of [
      DUMMY_CREATE_TOKEN,
      DUMMY_OWNER_KEY,
      await ownerHeader(DUMMY_OWNER_KEY),
      DUMMY_API_KEY,
      DUMMY_WRITE_TOKEN,
      DUMMY_CHANNEL_TOKEN,
      DUMMY_PASSWORD,
    ]) {
      expect(combined).not.toContain(secret);
    }
    const parsed = JSON.parse(out.stdout);
    expect(parsed.apiUrl).toBe(apiUrl);
    expect(parsed.auth.configured).toBe(true);
    expect(parsed.ownerKey.configured).toBe(true);
  });

  it("config command exits 0 cleanly when nothing is configured", async () => {
    const out = await cli(["config"]);
    expect(out.code, out.stderr).toBe(0);
    const parsed = JSON.parse(out.stdout);
    expect(parsed.apiUrl).toBeNull();
    expect(parsed.auth.configured).toBe(false);
    expect(parsed.ownerKey.configured).toBe(false);
  });

  it("redacts createToken from 401 server responses on create", async () => {
    writeJson(join(home, ".config/open-artifacts/config.json"), {
      apiUrl,
      createToken: DUMMY_CREATE_TOKEN,
    });
    const recipe = writeValidRecipe(project);
    const out = await cli(["create", recipe]);
    expect(out.code).not.toBe(0);
    const combined = out.stdout + out.stderr;
    expect(combined).not.toContain(DUMMY_CREATE_TOKEN);
    expect(combined).toContain("[REDACTED]");
  });

  it("redacts OPEN_ARTIFACTS_TOKEN from 401 and network failure paths", async () => {
    const recipe = writeValidRecipe(project);
    const authFail = await cli(["create", recipe], {
      OPEN_ARTIFACTS_URL: apiUrl,
      OPEN_ARTIFACTS_TOKEN: DUMMY_ENV_TOKEN,
    });
    expect(authFail.code).not.toBe(0);
    expect(authFail.stdout + authFail.stderr).not.toContain(DUMMY_ENV_TOKEN);

    const netFail = await cli(["create", recipe, "--api", closedPortUrl], {
      OPEN_ARTIFACTS_TOKEN: DUMMY_ENV_TOKEN,
    });
    expect(netFail.code).not.toBe(0);
    expect(netFail.stdout + netFail.stderr).not.toContain(DUMMY_ENV_TOKEN);
  });

  it("redacts sk_ API key on whoami and live 401 responses", async () => {
    writeJson(join(project, ".artifacts/config.json"), { apiUrl });
    writeJson(join(project, ".artifacts/credentials.json"), {
      apiKey: DUMMY_API_KEY,
      hosts: { apiKey: new URL(apiUrl).host },
    });

    const who = await cli(["whoami"]);
    expect(who.code).not.toBe(0);
    expect(who.stdout + who.stderr).not.toContain(DUMMY_API_KEY);
    expect(who.stderr).toContain("[REDACTED]");

    const live = await cli(["live", "art123456789"]);
    expect(live.code).not.toBe(0);
    expect(live.stdout + live.stderr).not.toContain(DUMMY_API_KEY);
    expect(live.stderr).toContain("[REDACTED]");
  });

  it("redacts owner key and derived owner header key on keys list 500 error", async () => {
    const configDir = join(home, ".config/open-artifacts");
    mkdirSync(configDir, { recursive: true });
    writeFileSync(join(configDir, "owner-key"), `${DUMMY_OWNER_KEY}\n`, {
      mode: 0o600,
    });
    writeFileSync(join(configDir, "owner-key-host"), `${apiUrl}\n`, {
      mode: 0o600,
    });
    const derivedHeader = await ownerHeader(DUMMY_OWNER_KEY);

    const out = await cli(["keys", "list"]);
    expect(out.code).not.toBe(0);
    const combined = out.stdout + out.stderr;
    expect(combined).not.toContain(DUMMY_OWNER_KEY);
    expect(combined).not.toContain(derivedHeader);
    expect(combined).toContain("[REDACTED]");
  });

  it("redacts write token on update, delete, show, and state 401 errors", async () => {
    const recipe = writeValidRecipe(project);
    writeJson(join(project, ".artifacts/config.json"), { apiUrl });
    writeJson(join(project, ".artifacts/manifest.json"), {
      manifestVersion: 2,
      artifacts: [
        {
          id: "art123456789",
          url: `${apiUrl}/a/art123456789`,
          version: 1,
          recipe,
        },
      ],
    });
    writeJson(join(project, ".artifacts/credentials.json"), {
      tokens: { art123456789: DUMMY_WRITE_TOKEN },
      hosts: { "token:art123456789": new URL(apiUrl).host },
    });

    for (const args of [
      ["update", "art123456789"],
      ["delete", "art123456789"],
      ["show", "art123456789"],
      ["state", "get", "art123456789", "k"],
    ]) {
      const out = await cli(args);
      expect(out.code).not.toBe(0);
      expect(out.stdout + out.stderr).not.toContain(DUMMY_WRITE_TOKEN);
      expect(out.stderr).toContain("[REDACTED]");
    }
  });

  it("config strips embedded URL credentials and never leaks createToken on host mismatch", async () => {
    const configDir = join(home, ".config/open-artifacts");
    mkdirSync(configDir, { recursive: true });
    writeJson(join(configDir, "config.json"), {
      apiUrl: "https://artifacts.example.test",
      createToken: DUMMY_CREATE_TOKEN,
    });
    const out = await cli(["config"], {
      OPEN_ARTIFACTS_URL: `https://alice:${DUMMY_PASSWORD}@other.example.test`,
      OPEN_ARTIFACTS_TOKEN: DUMMY_ENV_TOKEN,
    });
    expect(out.code, out.stderr).toBe(0);
    const combined = out.stdout + out.stderr;
    expect(combined).not.toContain(DUMMY_PASSWORD);
    expect(combined).not.toContain(DUMMY_CREATE_TOKEN);
    expect(combined).not.toContain(DUMMY_ENV_TOKEN);
    const parsed = JSON.parse(out.stdout);
    expect(parsed.apiUrl).toBe("https://other.example.test");
    expect(parsed.warning).toContain("other.example.test");
  });

  it("redacts tokens from malformed config JSON, bad URLs, and parseArgs errors", async () => {
    const configDir = join(home, ".config/open-artifacts");
    mkdirSync(configDir, { recursive: true });
    writeFileSync(
      join(configDir, "config.json"),
      `{"apiUrl":"${apiUrl}","createToken":"${DUMMY_CREATE_TOKEN}"`,
    );
    const badJson = await cli(["config"]);
    expect(badJson.code).not.toBe(0);
    expect(badJson.stdout + badJson.stderr).not.toContain(DUMMY_CREATE_TOKEN);

    rmSync(join(configDir, "config.json"));
    const badUrl = await cli([
      "whoami",
      "--api",
      `not a url ${DUMMY_CREATE_TOKEN}`,
      "--token",
      DUMMY_API_KEY,
    ]);
    expect(badUrl.code).not.toBe(0);
    expect(badUrl.stdout + badUrl.stderr).not.toContain(DUMMY_CREATE_TOKEN);
    expect(badUrl.stdout + badUrl.stderr).not.toContain(DUMMY_API_KEY);

    const badFlag = await cli([
      "config",
      "--token",
      DUMMY_CREATE_TOKEN,
      `--unknown=${DUMMY_CREATE_TOKEN}`,
    ]);
    expect(badFlag.code).not.toBe(0);
    expect(badFlag.stdout + badFlag.stderr).not.toContain(DUMMY_CREATE_TOKEN);
  });
});

describe("Skill documentation forbids reading or printing credential files", () => {
  it("SKILL.md explicitly forbids reading/catting/printing config and credential secrets", () => {
    const skill = readFileSync(join(SKILL_DIR, "SKILL.md"), "utf8");
    expect(skill).toMatch(/never\s+read,\s*`?cat`?/i);
    expect(skill).toContain("~/.config/open-artifacts/*");
    expect(skill).toContain(".artifacts/credentials.json");
    expect(skill).toContain('node "$ARTIFACT_CLI" config');
    expect(skill).not.toMatch(/\bcat\s+~\/\.config\/open-artifacts/);
  });

  it("references/auth.md and references/deployment.md do not instruct reading or catting config secrets", () => {
    for (const rel of ["references/auth.md", "references/deployment.md"]) {
      const content = readFileSync(join(SKILL_DIR, rel), "utf8");
      expect(content).not.toMatch(/\bcat\s+~\/\.config\/open-artifacts/);
      expect(content).not.toMatch(/\bcat\s+\.artifacts\/credentials\.json/);
      expect(content).toContain("~/.config/open-artifacts/*");
    }
  });
});
