import { env } from "cloudflare:workers";
import { beforeAll, describe, expect, it } from "vitest";
import type { AppContext } from "../../src/api";
import { createApp } from "../../src/app";
import { defaultAuthorizer } from "../../src/authorizer";
import { keyAuthorizer } from "../../src/keys";
import { sha256Hex } from "../../src/tokens";

// tests/features/directory.feature
const BASE = "http://artifacts.test";
const rand = (tag: string) =>
  `oak_${tag}_${[...crypto.getRandomValues(new Uint8Array(20))].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
const OWNER = rand("owner");
const TEAM = rand("team");
const ALL = rand("all");
const ENVELOPE = {
  salt: "AAAAAAAAAAAAAAAAAAAAAA==",
  iv: "AAAAAAAAAAAAAAAA",
  iterations: 600000,
};
// Ciphertext-shaped dummy (12-byte IV, 17+ bytes of data).
const COPY = { iv: "BBBBBBBBBBBBBBBB", data: "CCCCCCCCCCCCCCCCCCCCCCCCCCCC" };
const COPY2 = { iv: "DDDDDDDDDDDDDDDD", data: "EEEEEEEEEEEEEEEEEEEEEEEE" };

type Bindings = AppContext["Bindings"];
let keyEnv: Bindings;
const app = createApp(keyAuthorizer(defaultAuthorizer));

function call(path: string, key?: string, init: RequestInit = {}) {
  const headers = new Headers(init.headers);
  if (key) headers.set("x-oa-key", key);
  return app.fetch(new Request(`${BASE}${path}`, { ...init, headers }), keyEnv);
}

async function publish(title: string, extra: Record<string, unknown> = {}) {
  const res = await call("/api/artifacts", undefined, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      content: "<p>x</p>",
      title,
      description: `About ${title}`,
      favicon: "📊",
      ...extra,
    }),
  });
  return ((await res.json()) as { id: string }).id;
}

type Row = {
  id: string;
  url: string;
  title: string;
  description: string;
  favicon: string;
  updatedAt: string;
  protected: boolean;
  visibility: string;
  group: string | null;
};

const ids: Record<string, string> = {};
beforeAll(async () => {
  keyEnv = {
    ...env,
    OWNER_KEY_SHA256: await sha256Hex(OWNER),
    KEY_LIMITER: undefined,
  } as Bindings;
  await call("/api/keys", OWNER, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      label: "team",
      groups: ["team"],
      keyHash: await sha256Hex(TEAM),
    }),
  });
  await call("/api/keys", OWNER, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      label: "all",
      scope: { all: true },
      keyHash: await sha256Hex(ALL),
    }),
  });
  ids.team = await publish("Dir team page", {
    visibility: "org",
    orgId: "team",
  });
  ids.other = await publish("Dir other page", {
    visibility: "org",
    orgId: "other",
  });
  ids.private = await publish("Dir private page", { visibility: "private" });
  ids.public = await publish("Dir public page");
  ids.locked = await publish("Dir locked page", {
    content: "AAAA",
    encrypted: ENVELOPE,
  });
  ids.copied = await publish("Dir copied page", {
    content: "AAAA",
    encrypted: { ...ENVELOPE, ownerPassword: COPY },
  });
});

async function listed(key: string) {
  const res = await call("/api/artifacts", key);
  const text = await res.text();
  const { artifacts } = JSON.parse(text) as {
    artifacts: (Row & { ownerPassword?: unknown })[];
  };
  return { text, byId: new Map(artifacts.map((a) => [a.id, a])) };
}

function patch(id: string, key: string | undefined, body: unknown) {
  return call(`/api/artifacts/${id}`, key, {
    method: "PATCH",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
}

describe("list page at /a/", () => {
  it("serves an empty shell with only the key box, nothing inlined", async () => {
    const res = await call("/a/");
    expect(res.status).toBe(200);
    expect(res.headers.get("content-security-policy")).toContain(
      "connect-src 'self'",
    );
    const html = await res.text();
    expect(html).toContain('id="oa-key-form"');
    for (const id of Object.values(ids)) expect(html).not.toContain(id);
    expect(html).not.toContain("Dir public page");
    expect(html).not.toContain("Dir team page");
    // Even with a key header the shell stays the same (the list is fetched).
    expect(await (await call("/a/", OWNER)).text()).not.toContain(
      "Dir team page",
    );
  });
});

describe("list page with a saved key", () => {
  it("marks the page before first paint so the key box stays hidden", async () => {
    const html = await (await call("/a/")).text();
    const mark = html.indexOf('classList.add("oa-has-key")');
    expect(mark).toBeGreaterThan(-1);
    // The mark runs in <head>, before any body content can paint.
    expect(mark).toBeLessThan(html.indexOf("<body"));
    expect(html).toContain('id="oa-dir-loading"');
    expect(html).toMatch(/\.oa-has-key #oa-dir-locked\{display:none\}/);
    // No saved key: the unmarked page still shows the key box.
    expect(html).toContain('id="oa-key-form"');
  });
  it("clears the mark when the key is refused, missing or unreachable", async () => {
    const html = await (await call("/a/")).text();
    expect(html).toContain('classList.remove("oa-has-key")');
  });
});

describe("GET /api/artifacts", () => {
  it("answers 401 without a key or with a wrong key", async () => {
    expect((await call("/api/artifacts")).status).toBe(401);
    expect((await call("/api/artifacts", rand("wrong"))).status).toBe(401);
  });

  it("a group key lists only its group's pages", async () => {
    const res = await call("/api/artifacts", TEAM);
    expect(res.status).toBe(200);
    const { artifacts } = (await res.json()) as { artifacts: Row[] };
    const listed = artifacts.map((a) => a.id);
    expect(listed).toContain(ids.team);
    for (const hidden of [ids.other, ids.private, ids.public, ids.locked])
      expect(listed).not.toContain(hidden);
  });

  it("the owner key lists everything with the row fields", async () => {
    const { artifacts } = (await (
      await call("/api/artifacts", OWNER)
    ).json()) as { artifacts: Row[] };
    const byId = new Map(artifacts.map((a) => [a.id, a]));
    for (const id of Object.values(ids)) expect(byId.has(id), id).toBe(true);
    expect(byId.get(ids.team)).toMatchObject({
      title: "Dir team page",
      description: "About Dir team page",
      favicon: "📊",
      protected: false,
      visibility: "org",
      group: "team",
      url: `${BASE}/a/${ids.team}`,
    });
    expect(byId.get(ids.locked)).toMatchObject({
      protected: true,
      visibility: "public",
      group: null,
    });
    expect(typeof byId.get(ids.public)?.updatedAt).toBe("string");
    // Newest first.
    const times = artifacts.map((a) => a.updatedAt);
    expect([...times].sort().reverse()).toEqual(times);
  });

  it("never echoes the key", async () => {
    for (const key of [OWNER, TEAM]) {
      const text = await (await call("/api/artifacts", key)).text();
      expect(text).not.toContain(key);
    }
  });
});

describe("the owner's copy of a page password", () => {
  it("is listed for the owner key only, as ciphertext or null", async () => {
    const owner = await listed(OWNER);
    expect(owner.byId.get(ids.copied)?.ownerPassword).toEqual(COPY);
    // A password page with no saved copy: null, so the page can say so.
    expect(owner.byId.get(ids.locked)?.ownerPassword).toBeNull();
    // Pages without a password never carry the field.
    expect(owner.byId.get(ids.public)).not.toHaveProperty("ownerPassword");
    // A viewer key that sees the password pages gets no copy at all.
    const all = await listed(ALL);
    expect(all.byId.get(ids.copied)?.protected).toBe(true);
    expect(all.text).not.toContain("ownerPassword");
    expect(all.text).not.toContain(COPY.data);
    expect((await listed(TEAM)).text).not.toContain("ownerPassword");
  });

  it("never reaches the page, its envelope or its metadata", async () => {
    for (const path of [
      `/a/${ids.copied}`,
      `/api/artifacts/${ids.copied}`,
      `/api/artifacts/${ids.copied}/raw`,
    ]) {
      for (const key of [undefined, OWNER]) {
        const text = await (await call(path, key)).text();
        expect(text, path).not.toContain(COPY.data);
      }
    }
  });

  it("refuses a malformed copy", async () => {
    const res = await call("/api/artifacts", undefined, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        content: "AAAA",
        title: "bad",
        encrypted: { ...ENVELOPE, ownerPassword: { iv: "x", data: "y" } },
      }),
    });
    expect(res.status).toBe(400);
  });

  it("PATCH sets it for the current version: owner yes, viewer, stale or plain no", async () => {
    const id = await publish("Dir patched page", {
      content: "AAAA",
      encrypted: ENVELOPE,
    });
    expect(
      (await patch(id, ALL, { ownerPassword: COPY2, version: 1 })).status,
    ).toBe(404);
    expect(
      (await patch(ids.public, OWNER, { ownerPassword: COPY2, version: 1 }))
        .status,
    ).toBe(400);
    expect(
      (await patch(id, OWNER, { ownerPassword: { iv: "x" }, version: 1 }))
        .status,
    ).toBe(400);
    const ok = await patch(id, OWNER, { ownerPassword: COPY2, version: 1 });
    expect(ok.status).toBe(200);
    expect(await ok.json()).toEqual({ id, version: 1, ownerPassword: true });
    expect((await listed(OWNER)).byId.get(id)?.ownerPassword).toEqual(COPY2);
  });

  it("a new version without a copy clears it, so a stale password never shows", async () => {
    const created = await call("/api/artifacts", undefined, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        content: "AAAA",
        title: "Dir republished page",
        favicon: "📊",
        encrypted: { ...ENVELOPE, ownerPassword: COPY },
      }),
    });
    const { id, writeToken } = (await created.json()) as {
      id: string;
      writeToken: string;
    };
    const put = await call(`/api/artifacts/${id}`, undefined, {
      method: "PUT",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${writeToken}`,
      },
      body: JSON.stringify({ content: "BBBB", encrypted: ENVELOPE }),
    });
    expect(put.status).toBe(200);
    expect((await listed(OWNER)).byId.get(id)?.ownerPassword).toBeNull();
    // An old version can no longer take a copy.
    expect(
      (await patch(id, OWNER, { ownerPassword: COPY, version: 1 })).status,
    ).toBe(400);
  });
});

// Keep last: it adds 1000 rows straight into D1.
describe("a directory longer than the cap", () => {
  it("says the list was cut instead of hiding it", async () => {
    const before = (await (await call("/api/artifacts", OWNER)).json()) as {
      cut: boolean;
    };
    expect(before.cut).toBe(false);

    const db = (keyEnv as unknown as { DB: D1Database }).DB;
    const source = ids[Object.keys(ids)[0]];
    const cols = (
      await db.prepare("SELECT name FROM pragma_table_info('artifacts')").all<{
        name: string;
      }>()
    ).results.map((r) => r.name);
    const pick = cols
      .map((c) => (c === "id" ? "?" : c === "channel_hash" ? "NULL" : c))
      .join(",");
    const insert = db.prepare(
      `INSERT INTO artifacts (${cols.join(",")}) SELECT ${pick} FROM artifacts WHERE id = ?`,
    );
    await db.batch(
      Array.from({ length: 1000 }, (_, i) =>
        insert.bind(`cap${String(i).padStart(8, "0")}`, source),
      ),
    );

    const after = (await (await call("/api/artifacts", OWNER)).json()) as {
      artifacts: Row[];
      cut: boolean;
      cap: number;
    };
    expect(after.cut).toBe(true);
    expect(after.cap).toBe(1000);
    expect(after.artifacts).toHaveLength(1000);
    const html = await (await call("/a/")).text();
    expect(html).toContain("list cut at");
  });
});

describe("routes follow resources", () => {
  it("/ and /a go to the list at /a/, and carry no key", async () => {
    const root = await call("/", OWNER);
    expect(root.status).toBe(302);
    expect(root.headers.get("location")).toBe("/a/");
    const bare = await call("/a", OWNER);
    expect(bare.status).toBe(308);
    expect(bare.headers.get("location")).toBe("/a/");
    for (const res of [root, bare]) {
      expect(res.headers.get("location")).not.toContain(OWNER);
    }
  });

  it("the doc page moved to /docs", async () => {
    const res = await call("/docs");
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toContain("text/html");
    expect(await res.text()).toContain("Open Artifacts");
  });

  it("the old /directory and /api/directory paths are gone", async () => {
    expect((await call("/directory")).status).toBe(404);
    expect((await call("/directory", OWNER)).status).toBe(404);
    expect((await call("/api/directory", OWNER)).status).toBe(404);
  });

  it("an existing /a/{id} page still opens", async () => {
    const res = await call(`/a/${ids.public}`);
    expect(res.status).toBe(200);
    expect(await res.text()).toContain("Dir public page");
  });
});
