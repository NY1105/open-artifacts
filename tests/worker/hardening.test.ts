import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import type { AppContext } from "../../src/api";
import { createApp } from "../../src/app";
import { defaultAuthorizer } from "../../src/authorizer";
import { keyAuthorizer } from "../../src/keys";
import { D1R2Store } from "../../src/store";

// tests/features/hardening.feature — "Production hardening".
const BASE = "http://artifacts.test";
type Bindings = AppContext["Bindings"];
const testEnv = env as unknown as Bindings;
const app = createApp(keyAuthorizer(defaultAuthorizer));

const json = (method: string, body: unknown, token?: string): RequestInit => ({
  method,
  headers: {
    "content-type": "application/json",
    ...(token ? { authorization: `Bearer ${token}` } : {}),
  },
  body: typeof body === "string" ? body : JSON.stringify(body),
});

const call = (path: string, init?: RequestInit, e: Bindings = testEnv) =>
  app.fetch(new Request(`${BASE}${path}`, init), e);

async function publish() {
  const res = await call(
    "/api/artifacts",
    json("POST", {
      content: "<p>v1</p>",
      title: "t",
      favicon: "📊",
      state: "public",
    }),
  );
  expect(res.status).toBe(201);
  return (await res.json()) as { id: string; writeToken: string };
}

// A body stream with no Content-Length that counts what the Worker pulls.
function countedStream(totalBytes: number) {
  const chunk = new Uint8Array(64 * 1024).fill(0x61);
  const state = { pulled: 0 };
  const body = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (state.pulled >= totalBytes) return controller.close();
      state.pulled += chunk.length;
      controller.enqueue(chunk);
    },
  });
  return { body, state };
}

describe("streamed body without Content-Length", () => {
  const MIB = 1024 * 1024;
  const routes: [string, string][] = [
    ["POST", "/api/artifacts"],
    ["POST", "/api/artifacts/ID/comments"],
    ["PUT", "/api/artifacts/ID/state/k"],
    // Only POST /api/artifacts/:id/handoffs gets the larger upload cap; a
    // path that merely ends in "/handoffs" does not.
    ["PUT", "/api/artifacts/ID/state/handoffs"],
    ["PATCH", "/api/artifacts/ID/comments/handoffs"],
    ["PATCH", "/api/artifacts/ID/annotations/handoffs"],
    ["PUT", "/api/artifacts/ID/handoffs"],
  ];
  for (const [method, path] of routes) {
    it(`${method} ${path} is cut at the cap`, async () => {
      const { id } = await publish();
      const { body, state } = countedStream(16 * MIB);
      const req = new Request(`${BASE}${path.replace("ID", id)}`, {
        method,
        headers: { "content-type": "application/json" },
        body,
        duplex: "half",
      } as RequestInit);
      expect(req.headers.has("content-length")).toBe(false);
      const res = await app.fetch(req, testEnv);
      expect(res.status).toBe(413);
      // Default cap: 4 MiB content -> 6 MiB + 16 KiB request body.
      expect(state.pulled).toBeLessThan(7 * MIB);
    });
  }
});

describe("failed content write", () => {
  it("leaves the artifact on its last good version", async () => {
    const { id } = await publish();
    let fail = true;
    const flaky = new Proxy(testEnv.CONTENT, {
      get(target, prop) {
        if (prop === "put" && fail) {
          return () => Promise.reject(new Error("R2 unavailable"));
        }
        const value = Reflect.get(target, prop);
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
    const store = new D1R2Store(testEnv.DB, flaky);
    const record = await store.get(id);
    if (record === null) throw new Error("no record");
    const input = {
      content: "<p>v2</p>",
      format: null,
      title: "renamed",
      description: null,
      favicon: null,
      label: null,
      encrypted: null,
      baseVersion: null,
      force: false,
    };
    await expect(store.update(record, input)).rejects.toThrow("R2 unavailable");

    const after = await store.get(id);
    expect(after?.currentVersion).toBe(1);
    expect(after?.title).toBe("t");
    const page = await call(`/a/${id}`);
    expect(page.status).toBe(200);
    const raw = await call(`/api/artifacts/${id}/raw`);
    expect(await raw.text()).toBe("<p>v1</p>");

    fail = false;
    if (after === null) throw new Error("no record");
    expect(await store.update(after, input)).toBe(2);
  });
});

describe("JSON body that is not an object", () => {
  it("is a 400 on every JSON route", async () => {
    const { id, writeToken } = await publish();
    const comment = (await (
      await call(
        `/api/artifacts/${id}/comments`,
        json("POST", { body: "hi", author: "a" }),
      )
    ).json()) as { id: string };
    const routes: [string, string][] = [
      ["POST", "/api/artifacts"],
      ["PUT", `/api/artifacts/${id}`],
      ["POST", `/api/artifacts/${id}/comments`],
      ["PATCH", `/api/artifacts/${id}/comments/${comment.id}`],
      ["PUT", `/api/artifacts/${id}/live`],
      ["POST", `/api/artifacts/${id}/live/edit-stash`],
      ["POST", `/api/artifacts/${id}/live/edit-commit`],
      ["POST", `/api/artifacts/${id}/live/reply`],
      ["POST", "/api/blank"],
    ];
    for (const [method, path] of routes) {
      for (const body of ["null", "7", '"x"', "[]"]) {
        const res = await call(path, json(method, body, writeToken));
        expect(res.status, `${method} ${path} ${body}`).toBe(400);
      }
    }
  });
});

describe("comment rate limit", () => {
  it("refuses a limited visitor and lets the write token through", async () => {
    const { id, writeToken } = await publish();
    const limited = {
      ...testEnv,
      STATE_LIMITER: { limit: async () => ({ success: false }) },
    } as unknown as Bindings;
    const path = `/api/artifacts/${id}/comments`;
    const refused = await call(path, json("POST", { body: "spam" }), limited);
    expect(refused.status).toBe(429);
    const owner = await call(
      path,
      json("POST", { body: "mine" }, writeToken),
      limited,
    );
    expect(owner.status).toBe(201);
    const list = (await (await call(path)).json()) as {
      comments: { body: string }[];
    };
    expect(list.comments.map((c) => c.body)).toEqual(["mine"]);
  });
});
