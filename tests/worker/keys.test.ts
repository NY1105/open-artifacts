import { env } from "cloudflare:workers";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import type { AppContext } from "../../src/api";
import { createApp } from "../../src/app";
import { defaultAuthorizer } from "../../src/authorizer";
import { keyAuthorizer } from "../../src/keys";
import { sha256Hex } from "../../src/tokens";

// tests/features/keys.feature
const BASE = "http://artifacts.test";
const rand = () =>
  `oak_${[...crypto.getRandomValues(new Uint8Array(24))].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
const OWNER = rand();
const TEAM = rand();
const OTHER = rand();
const WRONG = rand();
const KEY_VALUES = [OWNER, TEAM, OTHER, WRONG];

type Bindings = AppContext["Bindings"];
let keyEnv: Bindings;
const app = createApp(keyAuthorizer(defaultAuthorizer));

function call(
  path: string,
  init: RequestInit = {},
  key?: string,
  environment?: Bindings,
) {
  const headers = new Headers(init.headers);
  if (key) headers.set("x-oa-key", key);
  return app.fetch(
    new Request(`${BASE}${path}`, { ...init, headers }),
    environment ?? keyEnv,
  );
}

async function publish(body: Record<string, unknown>) {
  const res = await call("/api/artifacts", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      content: "<p>secret body</p>",
      title: "Team plan",
      description: "Quarter notes",
      favicon: "📊",
      ...body,
    }),
  });
  return {
    status: res.status,
    json: (await res.json()) as {
      id: string;
      writeToken: string;
      error?: string;
    },
  };
}

async function addKey(key: string, groups: string[], label = "test") {
  const res = await call(
    "/api/keys",
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ label, groups, keyHash: await sha256Hex(key) }),
    },
    OWNER,
  );
  return {
    status: res.status,
    json: (await res.json()) as Record<string, unknown>,
  };
}

let teamKeyId = "";
let teamPage = "";
let otherPage = "";
let privatePage = "";
let publicPage = "";

beforeAll(async () => {
  // The real (simulated) KEY_LIMITER from wrangler.jsonc is dropped so the
  // wrong-key matrix cannot hit 429 by chance; the rate-limit test passes a stub.
  keyEnv = {
    ...env,
    OWNER_KEY_SHA256: await sha256Hex(OWNER),
    KEY_LIMITER: undefined,
  } as Bindings;
  const team = await addKey(TEAM, ["team"], "Anna laptop");
  teamKeyId = String(team.json.id);
  await addKey(OTHER, ["other"]);
  teamPage = (await publish({ visibility: "org", orgId: "team" })).json.id;
  otherPage = (await publish({ visibility: "org", orgId: "other" })).json.id;
  privatePage = (await publish({ visibility: "private" })).json.id;
  publicPage = (await publish({})).json.id;
});

afterEach(() => vi.restoreAllMocks());

describe("key admin API (owner only)", () => {
  it("registers a viewer key from its hash and never returns the hash", async () => {
    const res = await addKey(rand(), ["team", "client-a"], "Bo phone");
    expect(res.status).toBe(201);
    expect(res.json).toMatchObject({
      role: "viewer",
      groups: ["team", "client-a"],
      label: "Bo phone",
    });
    expect(JSON.stringify(res.json)).not.toMatch(/[0-9a-f]{64}/);
  });

  it("refuses without the owner key", async () => {
    const body = JSON.stringify({
      label: "x",
      groups: ["team"],
      keyHash: "a".repeat(64),
    });
    const init = {
      method: "POST",
      headers: { "content-type": "application/json" },
      body,
    };
    expect((await call("/api/keys", init)).status).toBe(401);
    expect((await call("/api/keys", init, TEAM)).status).toBe(403);
    expect((await call("/api/keys", {}, TEAM)).status).toBe(403);
  });

  it("rejects bad input", async () => {
    for (const body of [
      { label: "x", groups: ["team"], keyHash: "nothex" },
      { label: "x", groups: ["Bad Group!"], keyHash: "a".repeat(64) },
      { label: "x", groups: [], keyHash: "a".repeat(64) },
      { label: "", groups: ["team"], keyHash: "a".repeat(64) },
    ]) {
      const res = await call(
        "/api/keys",
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(body),
        },
        OWNER,
      );
      expect(res.status, JSON.stringify(body)).toBe(400);
    }
  });

  it("lists keys without hashes", async () => {
    const res = await call("/api/keys", {}, OWNER);
    expect(res.status).toBe(200);
    const text = await res.text();
    expect(text).toContain("Anna laptop");
    expect(text).not.toMatch(/[0-9a-f]{64}/);
  });

  it("tells a key holder who they are", async () => {
    expect(await (await call("/api/key", {}, OWNER)).json()).toEqual({
      role: "owner",
    });
    expect(await (await call("/api/key", {}, TEAM)).json()).toMatchObject({
      role: "viewer",
      groups: ["team"],
      label: "Anna laptop",
    });
    expect((await call("/api/key", {}, WRONG)).status).toBe(401);
    expect((await call("/api/key")).status).toBe(401);
  });
});

describe("publishing with a group", () => {
  it("rejects org visibility without a valid group", async () => {
    expect((await publish({ visibility: "org" })).status).toBe(400);
    expect(
      (await publish({ visibility: "org", orgId: "Bad Group!" })).status,
    ).toBe(400);
  });

  it("keeps the default public page unchanged", async () => {
    const meta = await (await call(`/api/artifacts/${publicPage}`)).json();
    expect(meta).toMatchObject({ title: "Team plan" });
    expect((await call(`/a/${publicPage}`)).status).toBe(200);
  });
});

describe("who opens what", () => {
  const routes = (id: string) => [
    `/api/artifacts/${id}/raw`,
    `/a/${id}/frame`,
    `/og/${id}`,
    `/api/artifacts/${id}`,
    `/api/artifacts/${id}/comments`,
  ];

  it("public page: everyone", async () => {
    for (const path of routes(publicPage)) {
      expect((await call(path)).status, path).toBe(200);
      expect((await call(path, {}, WRONG)).status, path).toBe(200);
    }
  });

  it("group page: owner and its group only", async () => {
    for (const path of routes(teamPage)) {
      expect((await call(path)).status, `none ${path}`).toBe(404);
      expect((await call(path, {}, WRONG)).status, `wrong ${path}`).toBe(404);
      expect((await call(path, {}, OTHER)).status, `other ${path}`).toBe(404);
      expect((await call(path, {}, TEAM)).status, `team ${path}`).toBe(200);
      expect((await call(path, {}, OWNER)).status, `owner ${path}`).toBe(200);
    }
    expect(
      await (await call(`/api/artifacts/${teamPage}/raw`, {}, TEAM)).text(),
    ).toBe("<p>secret body</p>");
    expect(
      (await call(`/api/artifacts/${otherPage}/raw`, {}, OTHER)).status,
    ).toBe(200);
  });

  it("private page: owner only", async () => {
    expect(
      (await call(`/api/artifacts/${privatePage}/raw`, {}, TEAM)).status,
    ).toBe(404);
    expect(
      (await call(`/api/artifacts/${privatePage}/raw`, {}, OWNER)).status,
    ).toBe(200);
  });

  it("a key is read only from the X-OA-Key header", async () => {
    const viaQuery = await app.fetch(
      new Request(`${BASE}/api/artifacts/${teamPage}/raw?key=${TEAM}`),
      keyEnv,
    );
    const viaBearer = await app.fetch(
      new Request(`${BASE}/api/artifacts/${teamPage}/raw`, {
        headers: { authorization: `Bearer ${TEAM}` },
      }),
      keyEnv,
    );
    const viaCookie = await app.fetch(
      new Request(`${BASE}/api/artifacts/${teamPage}/raw`, {
        headers: { cookie: `oa-key=${TEAM}` },
      }),
      keyEnv,
    );
    expect([viaQuery.status, viaBearer.status, viaCookie.status]).toEqual([
      404, 404, 404,
    ]);
  });

  it("keys never write", async () => {
    for (const key of [OWNER, TEAM]) {
      const put = await call(
        `/api/artifacts/${teamPage}`,
        {
          method: "PUT",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ content: "x", favicon: "📊" }),
        },
        key,
      );
      expect(put.status).toBe(401);
      expect(
        (await call(`/api/artifacts/${teamPage}`, { method: "DELETE" }, key))
          .status,
      ).toBe(401);
    }
  });

  it("the owner key can move a page to another group", async () => {
    const id = (await publish({})).json.id;
    const patch = (key?: string) =>
      call(
        `/api/artifacts/${id}`,
        {
          method: "PATCH",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ visibility: "org", orgId: "team" }),
        },
        key,
      );
    expect((await patch(TEAM)).status).toBe(404);
    expect((await patch(OWNER)).status).toBe(200);
    expect((await call(`/api/artifacts/${id}/raw`)).status).toBe(404);
    expect((await call(`/api/artifacts/${id}/raw`, {}, TEAM)).status).toBe(200);
  });

  it("a revoked key stops at once", async () => {
    const key = rand();
    const added = await addKey(key, ["team"]);
    expect((await call(`/api/artifacts/${teamPage}/raw`, {}, key)).status).toBe(
      200,
    );
    expect(
      (await call(`/api/keys/${added.json.id}`, { method: "DELETE" }, OWNER))
        .status,
    ).toBe(200);
    expect((await call(`/api/artifacts/${teamPage}/raw`, {}, key)).status).toBe(
      404,
    );
    expect(
      (await call(`/api/keys/${teamKeyId}`, { method: "DELETE" }, TEAM)).status,
    ).toBe(403);
  });
});

describe("the viewer page for a key-gated page", () => {
  it("serves an Enter key page with 401 and leaks nothing about the page", async () => {
    const res = await call(`/a/${teamPage}`);
    expect(res.status).toBe(401);
    const html = await res.text();
    expect(html).toContain('id="oa-key-form"');
    expect(html).not.toContain("Team plan");
    expect(html).not.toContain("Quarter notes");
    expect(html).not.toContain("secret body");
    expect(html).not.toContain("/login");
  });

  it("every host page carries the key chip with Forget key", async () => {
    for (const id of [publicPage, teamPage]) {
      const html = await (await call(`/a/${id}`)).text();
      expect(html).toContain("Forget key");
      expect(html).toContain('"x-oa-key"');
    }
  });

  it("password pages still ask for the password, even with the owner key", async () => {
    const id = (
      await publish({
        content: "AAAA",
        encrypted: {
          salt: "AAAAAAAAAAAAAAAAAAAAAA==",
          iv: "AAAAAAAAAAAAAAAA",
          iterations: 600000,
        },
      })
    ).json.id;
    const html = await (await call(`/a/${id}`, {}, OWNER)).text();
    expect(html).toContain('id="oa-password"');
    const raw = await (
      await call(`/api/artifacts/${id}/raw`, {}, OWNER)
    ).json();
    expect(raw).toMatchObject({ alg: "AES-GCM", ciphertext: "AAAA" });
  });
});

describe("abuse and leaks", () => {
  it("rate limits wrong keys but not right ones", async () => {
    const limited = {
      ...keyEnv,
      KEY_LIMITER: { limit: async () => ({ success: false }) },
    } as unknown as Bindings;
    expect(
      (await call(`/api/artifacts/${teamPage}/raw`, {}, WRONG, limited)).status,
    ).toBe(429);
    expect(
      (await call(`/api/artifacts/${teamPage}/raw`, {}, TEAM, limited)).status,
    ).toBe(200);
    expect(
      (await call(`/api/artifacts/${publicPage}/raw`, {}, undefined, limited))
        .status,
    ).toBe(200);
  });

  it("no response or log line ever contains a key value", async () => {
    const logs: string[] = [];
    for (const level of ["log", "info", "warn", "error", "debug"] as const) {
      vi.spyOn(console, level).mockImplementation((...args: unknown[]) => {
        logs.push(args.map(String).join(" "));
      });
    }
    const limited = {
      ...keyEnv,
      KEY_LIMITER: { limit: async () => ({ success: false }) },
    } as unknown as Bindings;
    const seen: string[] = [];
    const probes: [string, RequestInit, string | undefined, Bindings?][] = [
      [`/a/${teamPage}`, {}, TEAM],
      [`/a/${teamPage}`, {}, WRONG],
      [`/a/${teamPage}/`, {}, TEAM],
      [`/api/artifacts/${teamPage}/raw`, {}, WRONG],
      [`/api/artifacts/${teamPage}/raw`, {}, WRONG, limited],
      [`/api/artifacts/${teamPage}`, {}, OTHER],
      ["/api/key", {}, TEAM],
      ["/api/key", {}, WRONG],
      ["/api/keys", {}, TEAM],
      ["/api/keys", { method: "POST", body: "not json" }, OWNER],
      [
        "/api/keys",
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ label: "x", groups: ["team"], keyHash: "zz" }),
        },
        OWNER,
      ],
      [`/api/artifacts/${teamPage}`, { method: "PUT", body: "{}" }, TEAM],
      [`/api/artifacts/${teamPage}`, { method: "PATCH", body: "{}" }, OWNER],
      [`/og/${teamPage}`, {}, WRONG],
    ];
    for (const [path, init, key, environment] of probes) {
      const res = await call(path, init, key, environment);
      seen.push(path, String(res.status), await res.text());
      for (const [name, value] of res.headers) seen.push(`${name}: ${value}`);
    }
    const all = [...seen, ...logs].join("\n");
    for (const key of KEY_VALUES) expect(all).not.toContain(key);
    expect(seen.length).toBeGreaterThan(probes.length * 3);
  });
});
