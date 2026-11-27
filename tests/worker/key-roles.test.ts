import { env } from "cloudflare:workers";
import { beforeAll, describe, expect, it } from "vitest";
import type { AppContext } from "../../src/api";
import { createApp } from "../../src/app";
import { defaultAuthorizer } from "../../src/authorizer";
import { keyAuthorizer, ownerHeaderKey } from "../../src/keys";
import { sha256Hex } from "../../src/tokens";

// tests/features/keys.feature — "One key record for every key".
const BASE = "http://artifacts.test";
const rand = (tag: string) =>
  `oak_${tag}_${[...crypto.getRandomValues(new Uint8Array(20))].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
const OWNER = rand("owner");
const OWNER2 = rand("owner2");
const KEYS = {
  team: rand("team"),
  pages: rand("pages"),
  all: rand("all"),
  expired: rand("expired"),
  revoked: rand("revoked"),
  legacy: rand("legacy"),
};

type Bindings = AppContext["Bindings"];
let keyEnv: Bindings;
const app = createApp(keyAuthorizer(defaultAuthorizer));
const db = () => (keyEnv as unknown as { DB: D1Database }).DB;

function call(path: string, key?: string, init: RequestInit = {}) {
  const headers = new Headers(init.headers);
  if (key) headers.set("x-oa-key", key);
  return app.fetch(new Request(`${BASE}${path}`, { ...init, headers }), keyEnv);
}
const json = (body: unknown): RequestInit => ({
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify(body),
});

async function publish(title: string, extra: Record<string, unknown> = {}) {
  const res = await call(
    "/api/artifacts",
    undefined,
    json({ content: "<p>x</p>", title, favicon: "📊", ...extra }),
  );
  expect(res.status).toBe(201);
  return ((await res.json()) as { id: string }).id;
}

async function addKey(key: string, body: Record<string, unknown>) {
  return call(
    "/api/keys",
    OWNER,
    json({ label: "k", keyHash: await sha256Hex(key), ...body }),
  );
}

const listed = async (key: string) => {
  const res = await call("/api/artifacts", key);
  if (res.status !== 200) return res.status;
  return ((await res.json()) as { artifacts: { id: string }[] }).artifacts.map(
    (a) => a.id,
  );
};
// A gated page answers 200 with its content only to a key that opens it.
const opens = async (id: string, key?: string) =>
  (await call(`/api/artifacts/${id}/raw`, key)).status === 200;

const ENVELOPE = {
  salt: "AAAAAAAAAAAAAAAAAAAAAA==",
  iv: "AAAAAAAAAAAAAAAA",
  iterations: 600000,
};
const WRAP = { iv: "BBBBBBBBBBBBBBBB", key: "C".repeat(64) };

const ids: Record<string, string> = {};
beforeAll(async () => {
  keyEnv = {
    ...env,
    OWNER_KEY_SHA256: await sha256Hex(OWNER),
    KEY_LIMITER: undefined,
  } as Bindings;
  ids.team = await publish("R team", { visibility: "org", orgId: "team" });
  ids.other = await publish("R other", { visibility: "org", orgId: "other" });
  ids.private = await publish("R private", { visibility: "private" });
  ids.public = await publish("R public");
  ids.locked = await publish("R locked", {
    content: "AAAA",
    encrypted: ENVELOPE,
  });
  expect(
    (await addKey(KEYS.team, { scope: { groups: ["team"] } })).status,
  ).toBe(201);
  expect(
    (await addKey(KEYS.pages, { scope: { pages: [ids.other] } })).status,
  ).toBe(201);
  expect((await addKey(KEYS.all, { scope: { all: true } })).status).toBe(201);
  const revoked = (await (
    await addKey(KEYS.revoked, { scope: { all: true } })
  ).json()) as { id: string };
  await call(`/api/keys/${revoked.id}`, OWNER, { method: "DELETE" });
  // Rows the API cannot make: one already expired, one in the old format
  // (no role, no scope, only groups).
  await db()
    .prepare(
      "INSERT INTO access_keys (id, label, groups, key_hash, created_at, role, scope, expires_at) VALUES ('kexp', 'exp', '[]', ?, ?, 'viewer', '{\"all\":true}', ?)",
    )
    .bind(
      await sha256Hex(KEYS.expired),
      new Date().toISOString(),
      new Date(Date.now() - 1000).toISOString(),
    )
    .run();
  await db()
    .prepare(
      "INSERT INTO access_keys (id, label, groups, key_hash, created_at) VALUES ('kold', 'old', '[\"team\"]', ?, ?)",
    )
    .bind(await sha256Hex(KEYS.legacy), new Date().toISOString())
    .run();
});

describe("who each key is", () => {
  it("no key and a wrong key get 401", async () => {
    expect((await call("/api/key")).status).toBe(401);
    expect((await call("/api/key", rand("wrong"))).status).toBe(401);
    expect(await listed(rand("wrong"))).toBe(401);
    expect(await opens(ids.team)).toBe(false);
  });

  it("an expired key and a revoked key get 401", async () => {
    for (const key of [KEYS.expired, KEYS.revoked]) {
      expect((await call("/api/key", key)).status).toBe(401);
      expect(await listed(key)).toBe(401);
      expect(await opens(ids.team, key)).toBe(false);
    }
  });

  it("each viewer key reports its role and scope", async () => {
    const me = async (key: string) =>
      (await (await call("/api/key", key)).json()) as Record<string, unknown>;
    expect(await me(OWNER)).toEqual({ role: "owner" });
    expect(await me(KEYS.team)).toMatchObject({
      role: "viewer",
      scope: { groups: ["team"] },
      groups: ["team"],
    });
    expect(await me(KEYS.pages)).toMatchObject({
      role: "viewer",
      scope: { pages: [ids.other] },
      groups: [],
    });
    expect(await me(KEYS.all)).toMatchObject({
      role: "viewer",
      scope: { all: true },
    });
    // An old-format row still works as { groups }.
    expect(await me(KEYS.legacy)).toMatchObject({
      role: "viewer",
      scope: { groups: ["team"] },
    });
  });
});

describe("what each key opens and lists", () => {
  it("owner: every page", async () => {
    const list = (await listed(OWNER)) as string[];
    for (const id of Object.values(ids)) expect(list).toContain(id);
    for (const id of [ids.team, ids.other, ids.private])
      expect(await opens(id, OWNER)).toBe(true);
  });

  it("groups scope: only its group's org pages", async () => {
    for (const key of [KEYS.team, KEYS.legacy]) {
      expect(await listed(key)).toEqual([ids.team]);
      expect(await opens(ids.team, key)).toBe(true);
      expect(await opens(ids.other, key)).toBe(false);
      expect(await opens(ids.private, key)).toBe(false);
    }
  });

  it("pages scope: only the listed pages", async () => {
    expect(await listed(KEYS.pages)).toEqual([ids.other]);
    expect(await opens(ids.other, KEYS.pages)).toBe(true);
    expect(await opens(ids.team, KEYS.pages)).toBe(false);
  });

  it("all scope: every page except owner-only ones", async () => {
    const list = (await listed(KEYS.all)) as string[];
    expect(list).toEqual(
      expect.arrayContaining([ids.team, ids.other, ids.public, ids.locked]),
    );
    expect(list).not.toContain(ids.private);
    expect(await opens(ids.private, KEYS.all)).toBe(false);
  });
});

describe("making keys", () => {
  it("refuses admin, editor, unknown roles, bad scopes and past expiry", async () => {
    for (const [body, error] of [
      [
        { role: "admin", scope: { all: true } },
        'role "admin" is not supported yet',
      ],
      [
        { role: "editor", scope: { all: true } },
        'role "editor" is not supported yet',
      ],
      [{ role: "root", scope: { all: true } }, "role must be owner or viewer"],
      [{ scope: { all: false } }, "scope must be"],
      [{ scope: { groups: ["Bad Name"] } }, "groups must be"],
      [{ scope: { pages: [] } }, "scope.pages must be"],
      [
        { scope: { all: true }, expiresAt: "2001-01-01" },
        "expiresAt must be a future ISO date",
      ],
    ] as const) {
      const res = await addKey(rand("x"), body);
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(((await res.json()) as { error: string }).error).toContain(error);
    }
  });

  it("only the owner makes keys", async () => {
    const res = await call(
      "/api/keys",
      KEYS.all,
      json({ label: "x", role: "owner", keyHash: await sha256Hex(rand("x")) }),
    );
    expect(res.status).toBe(403);
  });

  it("a key with a future expiry works until then", async () => {
    const key = rand("soon");
    const res = await addKey(key, {
      scope: { groups: ["team"] },
      expiresAt: new Date(Date.now() + 3600_000).toISOString(),
    });
    expect(res.status).toBe(201);
    expect(((await res.json()) as { expiresAt: string }).expiresAt).toMatch(
      /Z$/,
    );
    expect(await opens(ids.team, key)).toBe(true);
  });
});

describe("password pages and ownerWrap", () => {
  it("stores an ownerWrap sent at publish and serves it with the envelope", async () => {
    const id = await publish("R wrapped", {
      content: "AAAA",
      encrypted: { ...ENVELOPE, ownerWrap: WRAP },
    });
    const raw = (await (
      await call(`/api/artifacts/${id}/raw`)
    ).json()) as Record<string, unknown>;
    expect(raw.ownerWrap).toEqual(WRAP);
    const page = await (await call(`/a/${id}`)).text();
    expect(page).toContain("ownerDecrypt");
    expect(page).toContain(WRAP.key);
  });

  it("refuses a malformed ownerWrap", async () => {
    const res = await call(
      "/api/artifacts",
      undefined,
      json({
        content: "AAAA",
        title: "bad",
        encrypted: { ...ENVELOPE, ownerWrap: { iv: "x", key: "y" } },
      }),
    );
    expect(res.status).toBe(400);
  });

  it("PATCH adds an ownerWrap: owner yes, no key or viewer no, plain page no", async () => {
    const patch = (
      id: string,
      key?: string,
      body: unknown = { ownerWrap: WRAP, version: 1 },
    ) =>
      call(`/api/artifacts/${id}`, key, {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
    expect((await patch(ids.locked)).status).toBe(404);
    expect((await patch(ids.locked, KEYS.all)).status).toBe(404);
    expect((await patch(ids.public, OWNER)).status).toBe(400);
    expect(
      (await patch(ids.locked, OWNER, { ownerWrap: WRAP, version: 9 })).status,
    ).toBe(400);
    const before = (await (
      await call(`/api/artifacts/${ids.locked}/raw`)
    ).json()) as Record<string, unknown>;
    expect(before.ownerWrap).toBeUndefined();
    expect((await patch(ids.locked, OWNER)).status).toBe(200);
    const after = (await (
      await call(`/api/artifacts/${ids.locked}/raw`)
    ).json()) as Record<string, unknown>;
    expect(after).toMatchObject({
      ...ENVELOPE,
      ciphertext: "AAAA",
      ownerWrap: WRAP,
    });
  });
});

// Keep last: it changes who the owner is for this file's database.
describe("owner records and the OWNER_KEY_SHA256 secret", () => {
  it("derives the header key the same way as the CLI and the browser", async () => {
    // Test vector, also pinned in tests/cli/owner-wrap.test.ts.
    expect(await ownerHeaderKey("oak_test_vector")).toBe(
      "oah_21J10HREULhqKbrWNVt6_HxErfSSY449G_PuBHzB8oA",
    );
  });

  it("an owner key cannot expire", async () => {
    const res = await call(
      "/api/keys",
      OWNER,
      json({
        label: "x",
        role: "owner",
        keyHash: await sha256Hex(await ownerHeaderKey(OWNER)),
        expiresAt: new Date(Date.now() + 3600_000).toISOString(),
      }),
    );
    expect(res.status).toBe(400);
    expect(((await res.json()) as { error: string }).error).toBe(
      "an owner key cannot expire",
    );
  });

  it("while the secret is the only owner, a different owner key is refused", async () => {
    const res = await addKey(OWNER2, { role: "owner" });
    expect(res.status).toBe(400);
    expect(((await res.json()) as { error: string }).error).toContain(
      "keys owner-migrate",
    );
    // The secret's own raw hash is not the record either: records hold the header key.
    const raw = await call(
      "/api/keys",
      OWNER,
      json({ label: "x", role: "owner", keyHash: await sha256Hex(OWNER) }),
    );
    expect(raw.status).toBe(400);
    // Nothing changed: the owner key still works.
    expect((await call("/api/key", OWNER)).status).toBe(200);
  });

  it("owner-migrate: the header key takes over, then the raw key and the secret are refused", async () => {
    const header = await ownerHeaderKey(OWNER);
    // Before: the header key is unknown, the raw key works by the secret.
    expect((await call("/api/key", header)).status).toBe(401);
    const res = await call(
      "/api/keys",
      OWNER,
      json({ label: "owner", role: "owner", keyHash: await sha256Hex(header) }),
    );
    expect(res.status).toBe(201);
    expect(await res.json()).toMatchObject({
      role: "owner",
      scope: { all: true },
    });
    expect(await (await call("/api/key", header)).json()).toEqual({
      role: "owner",
    });
    expect(await opens(ids.private, header)).toBe(true);
    expect((await call("/api/key", OWNER)).status).toBe(401);
    // With an owner record in place, the owner may add another owner key.
    const second = await call(
      "/api/keys",
      header,
      json({
        label: "second",
        role: "owner",
        keyHash: await sha256Hex(await ownerHeaderKey(OWNER2)),
      }),
    );
    expect(second.status).toBe(201);
    expect((await call("/api/key", await ownerHeaderKey(OWNER2))).status).toBe(
      200,
    );
    // The last owner record cannot be revoked (it would bring the secret back).
    const { keys } = (await (await call("/api/keys", header)).json()) as {
      keys: { id: string; role: string }[];
    };
    const ownerIds = keys.filter((k) => k.role === "owner").map((k) => k.id);
    expect(ownerIds).toHaveLength(2);
    const del = (id: string) =>
      call(`/api/keys/${id}`, header, { method: "DELETE" });
    expect((await del(ownerIds[1])).status).toBe(200);
    const last = await del(ownerIds[0]);
    expect(last.status).toBe(400);
    expect((await call("/api/key", header)).status).toBe(200);
    expect((await call("/api/key", OWNER)).status).toBe(401);
  });
});
