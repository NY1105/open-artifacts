import { env } from "cloudflare:workers";
import { beforeAll, describe, expect, it } from "vitest";
import type { AppContext } from "../../src/api";
import { createApp } from "../../src/app";
import { defaultAuthorizer } from "../../src/authorizer";
import { keyAuthorizer } from "../../src/keys";
import { sha256Hex } from "../../src/tokens";

// tests/features/state.feature — "Server-stored page state".
const BASE = "http://artifacts.test";
const rand = (tag: string) =>
  `oak_${tag}_${[...crypto.getRandomValues(new Uint8Array(20))].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
const OWNER = rand("owner");
const VIEWER = rand("viewer");

type Bindings = AppContext["Bindings"];
let testEnv: Bindings;
const app = createApp(keyAuthorizer(defaultAuthorizer));

function call(
  path: string,
  init: RequestInit & { key?: string; token?: string } = {},
) {
  const headers = new Headers(init.headers);
  if (init.key) headers.set("x-oa-key", init.key);
  if (init.token) headers.set("authorization", `Bearer ${init.token}`);
  if (init.body !== undefined) headers.set("content-type", "application/json");
  return app.fetch(
    new Request(`${BASE}${path}`, { ...init, headers }),
    testEnv,
  );
}

async function publish(extra: Record<string, unknown> = {}) {
  const res = await call("/api/artifacts", {
    method: "POST",
    key: extra.visibility ? OWNER : undefined,
    body: JSON.stringify({
      content: "<p>x</p>",
      title: "t",
      favicon: "📊",
      ...extra,
    }),
  });
  expect(res.status).toBe(201);
  return (await res.json()) as { id: string; writeToken: string };
}

const put = (
  id: string,
  key: string,
  body: unknown,
  auth: { key?: string; token?: string } = {},
) =>
  call(`/api/artifacts/${id}/state/${key}`, {
    method: "PUT",
    body: JSON.stringify(body),
    ...auth,
  });

type Doc = { key: string; value?: unknown; version: number; updatedAt: string };

beforeAll(async () => {
  testEnv = {
    ...env,
    OWNER_KEY_SHA256: await sha256Hex(OWNER),
    STATE_LIMITER: undefined,
  } as Bindings;
  const res = await call("/api/keys", {
    method: "POST",
    key: OWNER,
    body: JSON.stringify({
      label: "v",
      keyHash: await sha256Hex(VIEWER),
      scope: { all: true },
    }),
  });
  expect(res.status).toBe(201);
});

describe("page state", () => {
  it("is off unless the page opts in", async () => {
    const page = await publish();
    expect((await call(`/api/artifacts/${page.id}/state`)).status).toBe(404);
    expect(
      (await put(page.id, "a", { value: 1 }, { token: page.writeToken }))
        .status,
    ).toBe(404);
  });

  it("refuses an unknown state mode", async () => {
    const res = await call("/api/artifacts", {
      method: "POST",
      body: JSON.stringify({
        content: "x",
        title: "t",
        favicon: "📊",
        state: "everyone",
      }),
    });
    expect(res.status).toBe(400);
  });

  it("owner mode: only the write token or owner key writes; anyone reads", async () => {
    const page = await publish({ state: "owner" });
    expect((await put(page.id, "a", { value: 1 })).status).toBe(403);
    expect(
      (await put(page.id, "a", { value: 1 }, { key: VIEWER })).status,
    ).toBe(403);
    const ok = await put(
      page.id,
      "a",
      { value: { done: true } },
      {
        token: page.writeToken,
      },
    );
    expect(ok.status).toBe(200);
    expect(((await ok.json()) as { doc: Doc }).doc).toMatchObject({
      key: "a",
      value: { done: true },
      version: 1,
    });
    expect((await put(page.id, "b", { value: 2 }, { key: OWNER })).status).toBe(
      200,
    );
    const read = await call(`/api/artifacts/${page.id}/state/a`);
    expect(read.status).toBe(200);
    expect(read.headers.get("cache-control")).toContain("no-store");
    expect(((await read.json()) as { doc: Doc }).doc.value).toEqual({
      done: true,
    });
    const missing = await call(`/api/artifacts/${page.id}/state/zzz`);
    expect(await missing.json()).toEqual({ doc: null });
  });

  it("keys mode: a viewer key that opens the page writes; no key reads only", async () => {
    const page = await publish({ state: "keys" });
    expect((await put(page.id, "a", { value: 1 })).status).toBe(403);
    expect(
      (await put(page.id, "a", { value: 1 }, { key: VIEWER })).status,
    ).toBe(200);
    expect((await call(`/api/artifacts/${page.id}/state/a`)).status).toBe(200);
  });

  it("public mode: anyone who opens the page writes", async () => {
    const page = await publish({ state: "public" });
    expect((await put(page.id, "a", { value: [1, 2] })).status).toBe(200);
  });

  it("a gated page keeps its gate for state too", async () => {
    const page = await publish({
      state: "public",
      visibility: "org",
      orgId: "team",
    });
    expect((await call(`/api/artifacts/${page.id}/state`)).status).toBe(404);
    expect((await put(page.id, "a", { value: 1 })).status).toBe(404);
    expect(
      (await call(`/api/artifacts/${page.id}/state`, { key: OWNER })).status,
    ).toBe(200);
  });

  it("versioned writes: ifVersion matches or 409 with the current doc", async () => {
    const page = await publish({ state: "public" });
    await put(page.id, "k", { value: "one" });
    await put(page.id, "k", { value: "two" });
    const stale = await put(page.id, "k", { value: "x", ifVersion: 1 });
    expect(stale.status).toBe(409);
    expect(((await stale.json()) as { current: Doc }).current).toMatchObject({
      value: "two",
      version: 2,
    });
    expect((await put(page.id, "k", { value: "x", ifVersion: 0 })).status).toBe(
      409,
    );
    const fresh = await put(page.id, "k", { value: "three", ifVersion: 2 });
    expect(((await fresh.json()) as { doc: Doc }).doc.version).toBe(3);
    expect((await put(page.id, "n", { value: 1, ifVersion: 0 })).status).toBe(
      200,
    );
    expect(
      (
        await call(`/api/artifacts/${page.id}/state/k?ifVersion=1`, {
          method: "DELETE",
        })
      ).status,
    ).toBe(409);
    expect(
      (
        await call(`/api/artifacts/${page.id}/state/k?ifVersion=3`, {
          method: "DELETE",
        })
      ).status,
    ).toBe(200);
    expect(
      await (await call(`/api/artifacts/${page.id}/state/k`)).json(),
    ).toEqual({ doc: null });
  });

  it("limits: key pattern, value size, doc count", async () => {
    const page = await publish({ state: "public" });
    expect((await put(page.id, "bad%20key", { value: 1 })).status).toBe(400);
    expect((await put(page.id, "a".repeat(129), { value: 1 })).status).toBe(
      400,
    );
    expect((await put(page.id, "nov", {})).status).toBe(400);
    expect(
      (await put(page.id, "big", { value: "x".repeat(64 * 1024) })).status,
    ).toBe(413);
    const db = (testEnv as unknown as { DB: D1Database }).DB;
    const fill = [];
    for (let i = 0; i < 500; i += 1) {
      fill.push(
        db
          .prepare(
            "INSERT INTO page_state (artifact_id, key, value, version, updated_at) VALUES (?, ?, '1', 1, '2026-01-01T00:00:00.000Z')",
          )
          .bind(page.id, `k${i}`),
      );
    }
    await db.batch(fill);
    expect((await put(page.id, "one-more", { value: 1 })).status).toBe(413);
    // An existing key still updates when the page is full.
    expect((await put(page.id, "k1", { value: 2 })).status).toBe(200);
  });

  it("keeps state across versions and deletes it with the page", async () => {
    const page = await publish({ state: "public" });
    await put(page.id, "a", { value: 1 });
    const update = await call(`/api/artifacts/${page.id}`, {
      method: "PUT",
      token: page.writeToken,
      body: JSON.stringify({ content: "<p>v2</p>" }),
    });
    expect(update.status).toBe(200);
    const kept = await call(`/api/artifacts/${page.id}/state/a`);
    expect(((await kept.json()) as { doc: Doc }).doc.value).toBe(1);
    await call(`/api/artifacts/${page.id}`, {
      method: "DELETE",
      token: page.writeToken,
    });
    const db = (testEnv as unknown as { DB: D1Database }).DB;
    const left = await db
      .prepare("SELECT COUNT(*) AS n FROM page_state WHERE artifact_id = ?")
      .bind(page.id)
      .first<number>("n");
    expect(left).toBe(0);
  });

  it("an update can turn state off", async () => {
    const page = await publish({ state: "public" });
    await call(`/api/artifacts/${page.id}`, {
      method: "PUT",
      token: page.writeToken,
      body: JSON.stringify({ content: "<p>v2</p>", state: "off" }),
    });
    expect((await call(`/api/artifacts/${page.id}/state`)).status).toBe(404);
  });

  it("refuses state on password pages", async () => {
    const res = await call("/api/artifacts", {
      method: "POST",
      body: JSON.stringify({
        content: "Y2lwaGVy",
        title: "t",
        favicon: "📊",
        state: "public",
        encrypted: {
          salt: "AAAAAAAAAAAAAAAAAAAAAA==",
          iv: "AAAAAAAAAAAAAAAA",
          iterations: 600000,
        },
      }),
    });
    expect(res.status).toBe(400);
    expect(((await res.json()) as { error: string }).error).toContain(
      "password",
    );
  });

  it("since= polls: baseline has no values; later writes come back with values", async () => {
    const page = await publish({ state: "public" });
    await put(page.id, "a", { value: "first" });
    await put(page.id, "list.b", { value: "b" });
    const base = await call(`/api/artifacts/${page.id}/state?since=~`);
    const first = (await base.json()) as { docs: Doc[]; cursor: string };
    expect(first.docs.map((d) => [d.key, d.version, "value" in d])).toEqual([
      ["a", 1, false],
      ["list.b", 1, false],
    ]);
    expect(first.cursor).not.toBe("");
    await new Promise((done) => setTimeout(done, 5));
    await put(page.id, "a", { value: "second" });
    const next = (await (
      await call(
        `/api/artifacts/${page.id}/state?since=${encodeURIComponent(first.cursor)}`,
      )
    ).json()) as { docs: Doc[] };
    const a = next.docs.find((d) => d.key === "a");
    expect(a).toMatchObject({ value: "second", version: 2 });
    const prefixed = (await (
      await call(`/api/artifacts/${page.id}/state?prefix=list.`)
    ).json()) as { docs: Doc[] };
    expect(prefixed.docs).toEqual([
      expect.objectContaining({ key: "list.b", value: "b" }),
    ]);
  });

  it("rate-limits writes from visitors but not from the owner", async () => {
    const page = await publish({ state: "public" });
    const limited = {
      ...testEnv,
      STATE_LIMITER: { limit: async () => ({ success: false }) },
    };
    const send = (headers: Record<string, string>) =>
      app.fetch(
        new Request(`${BASE}/api/artifacts/${page.id}/state/a`, {
          method: "PUT",
          headers: { "content-type": "application/json", ...headers },
          body: JSON.stringify({ value: 1 }),
        }),
        limited as Bindings,
      );
    expect((await send({})).status).toBe(429);
    expect(
      (await send({ authorization: `Bearer ${page.writeToken}` })).status,
    ).toBe(200);
  });
});
