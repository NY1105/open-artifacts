import { env } from "cloudflare:workers";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import type { AppContext } from "../../src/api";
import { createApp } from "../../src/app";
import { defaultAuthorizer } from "../../src/authorizer";
import { keyAuthorizer } from "../../src/keys";
import { sha256Hex } from "../../src/tokens";
import { TTS_MODEL, TTS_VOICE, ttsCacheKey } from "../../src/tts-api";
import { FRAME_TTS_SCRIPT, ttsRelayScript } from "../../src/wrap";

// tests/features/tts.feature — "Read-aloud audio".
const BASE = "http://artifacts.test";
const rand = (tag: string) =>
  `oak_${tag}_${[...crypto.getRandomValues(new Uint8Array(20))].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
const OWNER = rand("owner");
const VIEWER = rand("viewer");
const SECRET = "sk_test_elevenlabs_secret";
const MP3 = new Uint8Array([0x49, 0x44, 0x33, 4, 0, 0, 0, 0, 0, 1, 0xff]);

type Bindings = AppContext["Bindings"];
let testEnv: Bindings;
const app = createApp(keyAuthorizer(defaultAuthorizer));
// A text no other test (or earlier run) has cached.
const fresh = (tag: string) => `${tag} ${crypto.randomUUID()}`;

function call(
  path: string,
  init: RequestInit & { key?: string } = {},
  bindings: Bindings = testEnv,
) {
  const headers = new Headers(init.headers);
  if (init.key) headers.set("x-oa-key", init.key);
  if (init.body !== undefined && !headers.has("content-type"))
    headers.set("content-type", "application/json");
  return app.fetch(
    new Request(`${BASE}${path}`, { ...init, headers }),
    bindings,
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
  return (await res.json()) as { id: string };
}

const speak = (
  id: string,
  body: unknown,
  init: { key?: string; headers?: Record<string, string> } = {},
  bindings: Bindings = testEnv,
) =>
  call(
    `/api/artifacts/${id}/tts`,
    {
      method: "POST",
      body: JSON.stringify(body),
      ...init,
      // What the viewer's host page sends.
      headers: { "sec-fetch-site": "same-origin", ...init.headers },
    },
    bindings,
  );

// Stands in for ElevenLabs: every other fetch would be a bug.
function mockElevenLabs(
  respond: () => Response = () =>
    new Response(MP3, { headers: { "content-type": "audio/mpeg" } }),
) {
  return vi
    .spyOn(globalThis, "fetch")
    .mockImplementation(async () => respond());
}

const errorOf = async (res: Response) =>
  ((await res.json()) as { error: string }).error;

beforeAll(async () => {
  testEnv = {
    ...env,
    OWNER_KEY_SHA256: await sha256Hex(OWNER),
    ELEVENLABS_API_KEY: SECRET,
    TTS_LIMITER: { limit: async () => ({ success: true }) },
    TTS_GLOBAL_LIMITER: { limit: async () => ({ success: true }) },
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

afterEach(() => {
  vi.restoreAllMocks();
});

describe("POST /api/artifacts/:id/tts", () => {
  it("answers 503 unless the key and both limiters are configured", async () => {
    const upstream = mockElevenLabs();
    const page = await publish();
    for (const missing of [
      "ELEVENLABS_API_KEY",
      "TTS_LIMITER",
      "TTS_GLOBAL_LIMITER",
    ] as const) {
      const res = await speak(page.id, { text: "hi" }, {}, {
        ...testEnv,
        [missing]: undefined,
      } as Bindings);
      expect(res.status).toBe(503);
      expect(await errorOf(res)).toBe("TTS not configured");
    }
    expect(upstream).not.toHaveBeenCalled();
  });

  it("answers 404 for an unknown page", async () => {
    const upstream = mockElevenLabs();
    expect((await speak("nope12345678", { text: "hi" })).status).toBe(404);
    expect(upstream).not.toHaveBeenCalled();
  });

  it("refuses password pages with 403", async () => {
    const upstream = mockElevenLabs();
    const page = await publish({
      content: "Y2lwaGVy",
      encrypted: {
        salt: "AAAAAAAAAAAAAAAAAAAAAA==",
        iv: "AAAAAAAAAAAAAAAA",
        iterations: 600000,
      },
    });
    const res = await speak(page.id, { text: "hi" });
    expect(res.status).toBe(403);
    expect(await errorOf(res)).toContain("password");
    expect(upstream).not.toHaveBeenCalled();
  });

  it("keeps a gated page's gate: the same 404 as an unknown page without a key, audio with one", async () => {
    const upstream = mockElevenLabs();
    const page = await publish({ visibility: "org", orgId: "team" });
    const text = fresh("gated");
    const hidden = await speak(page.id, { text });
    const unknown = await speak("nope12345678", { text });
    expect(hidden.status).toBe(404);
    expect(await hidden.text()).toBe(await unknown.text());
    expect((await speak(page.id, { text }, { key: rand("wrong") })).status)
      // A wrong key is a 401/403 from the key layer, never audio.
      .toBeGreaterThanOrEqual(401);
    expect(upstream).not.toHaveBeenCalled();
    const ok = await speak(page.id, { text }, { key: VIEWER });
    expect(ok.status).toBe(200);
    expect(upstream).toHaveBeenCalledTimes(1);
  });

  it("answers only same-origin browser requests: cross-site and headerless (curl) get 403", async () => {
    const upstream = mockElevenLabs();
    const page = await publish();
    const text = fresh("origin");
    const post = (headers: Record<string, string>) =>
      call(`/api/artifacts/${page.id}/tts`, {
        method: "POST",
        body: JSON.stringify({ text }),
        headers,
      });
    const refused: Record<string, string>[] = [
      {}, // raw curl: neither header
      { "sec-fetch-site": "cross-site" },
      { "sec-fetch-site": "same-site" },
      { "sec-fetch-site": "none" },
      { origin: "https://evil.example" },
      { origin: "null" },
      { "sec-fetch-site": "same-origin", origin: "https://evil.example" },
      { "sec-fetch-site": "cross-site", origin: BASE },
    ];
    for (const headers of refused) {
      const res = await post(headers);
      expect([headers, res.status]).toEqual([headers, 403]);
    }
    expect(upstream).not.toHaveBeenCalled();
    const allowed: Record<string, string>[] = [
      { "sec-fetch-site": "same-origin" },
      { origin: BASE },
      { "sec-fetch-site": "same-origin", origin: BASE },
    ];
    for (const headers of allowed) {
      expect((await post(headers)).status).toBe(200);
    }
  });

  it("refuses bad input with 400, 413 and 415", async () => {
    const upstream = mockElevenLabs();
    const page = await publish();
    for (const body of [{}, { text: "" }, { text: "  \n " }, { text: 7 }, []]) {
      expect((await speak(page.id, body)).status).toBe(400);
    }
    const bad = await call(`/api/artifacts/${page.id}/tts`, {
      method: "POST",
      body: "{not json",
      headers: { "sec-fetch-site": "same-origin" },
    });
    expect(bad.status).toBe(400);
    const long = await speak(page.id, { text: "a".repeat(8001) });
    expect(long.status).toBe(400);
    expect(await errorOf(long)).toBe("text over 8000 characters");
    const plain = await speak(
      page.id,
      { text: "hi" },
      { headers: { "content-type": "text/plain" } },
    );
    expect(plain.status).toBe(415);
    const huge = await speak(page.id, { text: "a".repeat(70_000) });
    expect(huge.status).toBe(413);
    expect(upstream).not.toHaveBeenCalled();
  });

  it("accepts exactly 8000 characters", async () => {
    const upstream = mockElevenLabs();
    const page = await publish();
    const text = fresh("max").padEnd(8000, "a");
    expect((await speak(page.id, { text })).status).toBe(200);
    expect(upstream).toHaveBeenCalledTimes(1);
  });

  it("MISS calls ElevenLabs with Maisie on eleven_v4_turbo; the replay is a HIT with 0 calls", async () => {
    const upstream = mockElevenLabs();
    const page = await publish();
    const text = fresh("card");

    const miss = await speak(page.id, { text: `  ${text}\n` });
    expect(miss.status).toBe(200);
    expect(miss.headers.get("content-type")).toBe("audio/mpeg");
    expect(miss.headers.get("x-tts-cache")).toBe("MISS");
    expect(miss.headers.get("cache-control")).toBe(
      "private, max-age=604800, immutable",
    );
    expect(new Uint8Array(await miss.arrayBuffer())).toEqual(MP3);

    expect(upstream).toHaveBeenCalledTimes(1);
    const [url, init] = upstream.mock.calls[0] as [string, RequestInit];
    expect(url).toBe(
      "https://api.elevenlabs.io/v1/text-to-speech/QtY3JBOUKEB5xzrRfOKc?output_format=mp3_44100_128",
    );
    expect(init.method).toBe("POST");
    expect(new Headers(init.headers).get("xi-api-key")).toBe(SECRET);
    // The text is sent trimmed: that is also what the cache key hashes.
    expect(JSON.parse(init.body as string)).toEqual({
      text,
      model_id: "eleven_v4_turbo",
    });
    expect(TTS_MODEL).toBe("eleven_v4_turbo");
    expect(TTS_VOICE).toBe("QtY3JBOUKEB5xzrRfOKc");

    // Stored in R2 under the versioned model/voice/sha256 key.
    const key = await ttsCacheKey(text, { id: page.id, visibility: "public" });
    expect(key).toBe(
      `tts/v1/eleven_v4_turbo/QtY3JBOUKEB5xzrRfOKc/pub/${await sha256Hex(text)}.mp3`,
    );
    const stored = await testEnv.CONTENT.get(key);
    expect(
      new Uint8Array((await stored?.arrayBuffer()) ?? new ArrayBuffer(0)),
    ).toEqual(MP3);

    upstream.mockClear();
    // Another public page, same text: public pages share the cache.
    const other = await publish();
    for (const id of [page.id, other.id]) {
      const hit = await speak(id, { text });
      expect(hit.status).toBe(200);
      expect(hit.headers.get("content-type")).toBe("audio/mpeg");
      expect(hit.headers.get("x-tts-cache")).toBe("HIT");
      expect(new Uint8Array(await hit.arrayBuffer())).toEqual(MP3);
    }
    expect(upstream).toHaveBeenCalledTimes(0);
  });

  it("never puts the API key in a response", async () => {
    mockElevenLabs();
    const page = await publish();
    const responses = [
      await speak(page.id, { text: fresh("leak") }),
      await speak(page.id, { text: "" }),
    ];
    mockElevenLabs(() => new Response(`bad key ${SECRET}`, { status: 401 }));
    vi.spyOn(console, "error").mockImplementation(() => {});
    responses.push(await speak(page.id, { text: fresh("leak-502") }));
    expect(responses.map((r) => r.status)).toEqual([200, 400, 502]);
    for (const res of responses) {
      expect(JSON.stringify([...res.headers])).not.toContain(SECRET);
      expect(await res.text()).not.toContain(SECRET);
    }
  });

  it("rate-limits uncached requests per client IP across pages; cached audio still plays", async () => {
    const upstream = mockElevenLabs();
    const pageA = await publish();
    const pageB = await publish();
    const cachedText = fresh("cached");
    expect((await speak(pageA.id, { text: cachedText })).status).toBe(200);
    upstream.mockClear();

    // One uncached text per key, like the real binding with limit 1.
    const seen: string[] = [];
    const globalKeys: string[] = [];
    const limited = {
      ...testEnv,
      TTS_LIMITER: {
        limit: async ({ key }: { key: string }) => {
          seen.push(key);
          return { success: seen.filter((k) => k === key).length <= 1 };
        },
      },
      TTS_GLOBAL_LIMITER: {
        limit: async ({ key }: { key: string }) => {
          globalKeys.push(key);
          return { success: true };
        },
      },
    } as Bindings;
    const from = (ip: string) => ({ headers: { "cf-connecting-ip": ip } });
    const first = await speak(
      pageA.id,
      { text: fresh("a") },
      from("203.0.113.9"),
      limited,
    );
    expect(first.status).toBe(200);
    // Same IP, another page: the same budget, so no page-hopping.
    const hop = await speak(
      pageB.id,
      { text: fresh("b") },
      from("203.0.113.9"),
      limited,
    );
    expect(hop.status).toBe(429);
    expect(seen).toEqual(["203.0.113.9", "203.0.113.9"]);
    // A refused client does not use up the global budget.
    expect(globalKeys).toEqual(["global"]);
    expect(upstream).toHaveBeenCalledTimes(1);
    const other = await speak(
      pageB.id,
      { text: fresh("c") },
      from("203.0.113.10"),
      limited,
    );
    expect(other.status).toBe(200);

    upstream.mockClear();
    const replay = await speak(
      pageB.id,
      { text: cachedText },
      from("203.0.113.9"),
      limited,
    );
    expect(replay.status).toBe(200);
    expect(replay.headers.get("x-tts-cache")).toBe("HIT");
    expect(upstream).not.toHaveBeenCalled();
  });

  it("the global cap stops uncached requests from any IP; cached audio still plays", async () => {
    const upstream = mockElevenLabs();
    const page = await publish();
    const cachedText = fresh("cached-global");
    expect((await speak(page.id, { text: cachedText })).status).toBe(200);
    upstream.mockClear();

    const globalKeys: string[] = [];
    const capped = {
      ...testEnv,
      TTS_GLOBAL_LIMITER: {
        limit: async ({ key }: { key: string }) => {
          globalKeys.push(key);
          return { success: false };
        },
      },
    } as Bindings;
    // Every request from a new IP, as a rotating IPv6 range would send.
    for (let i = 0; i < 3; i++) {
      const res = await speak(
        page.id,
        { text: fresh(`drain ${i}`) },
        { headers: { "cf-connecting-ip": `2001:db8::${i}` } },
        capped,
      );
      expect(res.status).toBe(429);
    }
    expect(globalKeys).toEqual(["global", "global", "global"]);
    expect(upstream).not.toHaveBeenCalled();
    const replay = await speak(page.id, { text: cachedText }, {}, capped);
    expect(replay.headers.get("x-tts-cache")).toBe("HIT");
  });

  it("the simulated wrangler.jsonc bindings: 30 uncached a minute per IP, 60 for everyone, then 429", async () => {
    mockElevenLabs();
    const page = await publish();
    const real = {
      ...testEnv,
      TTS_LIMITER: (env as Bindings).TTS_LIMITER,
      TTS_GLOBAL_LIMITER: (env as Bindings).TTS_GLOBAL_LIMITER,
    } as Bindings;
    expect(real.TTS_LIMITER).toBeDefined();
    expect(real.TTS_GLOBAL_LIMITER).toBeDefined();
    const burst = async (ip: string, n: number) => {
      const statuses: number[] = [];
      for (let i = 0; i < n; i++) {
        const res = await speak(
          page.id,
          { text: fresh(`burst ${ip} ${i}`) },
          { headers: { "cf-connecting-ip": ip } },
          real,
        );
        statuses.push(res.status);
      }
      return statuses;
    };
    const one = await burst("198.51.100.1", 31);
    expect(one.slice(0, 30)).toEqual(Array(30).fill(200));
    expect(one[30]).toBe(429);
    // 30 more from a second IP reach the global 60; a third IP is refused
    // on its first request.
    expect(await burst("198.51.100.2", 30)).toEqual(Array(30).fill(200));
    expect(await burst("198.51.100.3", 1)).toEqual([429]);
  });

  it("a gated page's audio is cached apart: a public page cannot probe it", async () => {
    const upstream = mockElevenLabs();
    const gated = await publish({ visibility: "org", orgId: "team" });
    const open = await publish();
    const text = fresh("secret roadmap");
    const spoken = await speak(gated.id, { text }, { key: VIEWER });
    expect(spoken.headers.get("x-tts-cache")).toBe("MISS");
    const sha = await sha256Hex(text);
    const gatedKey = `tts/v1/eleven_v4_turbo/QtY3JBOUKEB5xzrRfOKc/gated/${gated.id}/${sha}.mp3`;
    expect(await ttsCacheKey(text, { id: gated.id, visibility: "org" })).toBe(
      gatedKey,
    );
    expect(await testEnv.CONTENT.get(gatedKey)).not.toBeNull();

    // The same text on a public page is a MISS, not a HIT.
    const probe = await speak(open.id, { text });
    expect(probe.headers.get("x-tts-cache")).toBe("MISS");
    expect(upstream).toHaveBeenCalledTimes(2);
    // The gated page still replays from its own cache.
    upstream.mockClear();
    const replay = await speak(gated.id, { text }, { key: VIEWER });
    expect(replay.headers.get("x-tts-cache")).toBe("HIT");
    expect(upstream).not.toHaveBeenCalled();
  });

  it("answers 502, never 500, when ElevenLabs times out or the network fails", async () => {
    const page = await publish();
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    const timeoutSpy = vi.spyOn(AbortSignal, "timeout");
    const upstream = vi.spyOn(globalThis, "fetch");
    for (const thrown of [
      new DOMException(`timed out with key ${SECRET}`, "TimeoutError"),
      new TypeError("network down"),
    ]) {
      upstream.mockRejectedValueOnce(thrown);
      const text = fresh("timeout");
      const res = await speak(page.id, { text });
      expect(res.status).toBe(502);
      expect(await res.json()).toEqual({ error: "tts_failed", status: 0 });
      expect(
        await testEnv.CONTENT.get(
          await ttsCacheKey(text, { id: page.id, visibility: "public" }),
        ),
      ).toBeNull();
    }
    // The fetch carries a 30 s timeout signal.
    expect(timeoutSpy).toHaveBeenCalledWith(30_000);
    const init = upstream.mock.calls[0][1] as RequestInit;
    expect(init.signal).toBe(timeoutSpy.mock.results[0].value);
    // Only the error's name is logged, never its message.
    expect(logged.mock.calls.flat().join(" ")).not.toContain(SECRET);
    expect(logged).toHaveBeenCalledWith(
      "tts: ElevenLabs fetch failed: TimeoutError",
    );
  });

  it("stores the paid audio through waitUntil, so a client that leaves does not lose it", async () => {
    mockElevenLabs();
    const page = await publish();
    const text = fresh("wait-until");
    const pending: Promise<unknown>[] = [];
    const ctx = {
      waitUntil: (p: Promise<unknown>) => void pending.push(p),
      passThroughOnException: () => {},
      props: {},
    } as unknown as ExecutionContext;
    // The response is never read: the client is gone.
    const res = await app.fetch(
      new Request(`${BASE}/api/artifacts/${page.id}/tts`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "sec-fetch-site": "same-origin",
        },
        body: JSON.stringify({ text }),
      }),
      testEnv,
      ctx,
    );
    expect(res.status).toBe(200);
    await res.body?.cancel();
    expect(pending).toHaveLength(1);
    await Promise.all(pending);
    const stored = await testEnv.CONTENT.get(
      await ttsCacheKey(text, { id: page.id, visibility: "public" }),
    );
    expect(
      new Uint8Array((await stored?.arrayBuffer()) ?? new ArrayBuffer(0)),
    ).toEqual(MP3);
  });

  it("does not cache a failed or empty ElevenLabs answer", async () => {
    const page = await publish();
    const text = fresh("fail");
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    let upstream = mockElevenLabs(
      () => new Response("quota_exceeded", { status: 429 }),
    );
    const failed = await speak(page.id, { text });
    expect(failed.status).toBe(502);
    expect(await failed.json()).toEqual({ error: "tts_failed", status: 429 });
    expect(logged).toHaveBeenCalledTimes(1);

    upstream = mockElevenLabs(() => new Response(new Uint8Array(0)));
    expect((await speak(page.id, { text })).status).toBe(502);
    expect(
      await testEnv.CONTENT.get(
        await ttsCacheKey(text, { id: page.id, visibility: "public" }),
      ),
    ).toBeNull();

    upstream = mockElevenLabs();
    upstream.mockClear();
    const ok = await speak(page.id, { text });
    expect(ok.headers.get("x-tts-cache")).toBe("MISS");
    expect(upstream).toHaveBeenCalledTimes(1);
  });
});

// A frame window and a host window wired together the way the browser wires
// them: postMessage delivers asynchronously with e.source set to the sender.
function bridge(artifactId: string, hostFetch: typeof fetch) {
  type Listener = (e: { source: unknown; data: unknown }) => void;
  const frameListeners: Listener[] = [];
  const hostListeners: Listener[] = [];
  const toHost: Array<Record<string, unknown>> = [];
  const toFrame: Array<{ msg: Record<string, unknown>; transfer: unknown[] }> =
    [];
  const deliver = (listeners: Listener[], source: unknown, data: unknown) =>
    queueMicrotask(() => {
      for (const fn of listeners) fn({ source, data });
    });
  const parent = {
    postMessage(msg: Record<string, unknown>) {
      toHost.push(msg);
      deliver(hostListeners, frameWin, msg);
    },
  };
  const frameWin: Record<string, unknown> = {
    parent,
    addEventListener: (_: string, fn: Listener) => frameListeners.push(fn),
    postMessage(msg: Record<string, unknown>, _o: string, transfer: unknown[]) {
      toFrame.push({ msg, transfer });
      deliver(frameListeners, parent, msg);
    },
  };
  const hostWin = {
    addEventListener: (_: string, fn: Listener) => hostListeners.push(fn),
  };
  const hostDoc = {
    getElementById: (id: string) =>
      id === "oa-frame" ? { contentWindow: frameWin } : null,
  };
  new Function("window", FRAME_TTS_SCRIPT)(frameWin);
  new Function(
    "window",
    "document",
    "fetch",
    "localStorage",
    ttsRelayScript(artifactId),
  )(hostWin, hostDoc, hostFetch, { getItem: () => "oak_saved" });
  const tts = (
    frameWin.oa as {
      tts: {
        fetchAudio(t: unknown, o?: { signal?: AbortSignal }): Promise<Blob>;
      };
    }
  ).tts;
  return { tts, toHost, toFrame, hostListeners, frameWin };
}

describe("oa.tts goes through the host page only", () => {
  it("resolves an audio/mpeg Blob from the transferred ArrayBuffer", async () => {
    const calls: Array<[string, RequestInit]> = [];
    const { tts, toHost, toFrame } = bridge("abc/123", (async (
      url: string,
      init: RequestInit,
    ) => {
      calls.push([url, init]);
      return new Response(MP3, { headers: { "x-tts-cache": "MISS" } });
    }) as typeof fetch);

    const blob = await tts.fetchAudio("Read this card");
    expect(blob).toBeInstanceOf(Blob);
    expect(blob.type).toBe("audio/mpeg");
    expect(new Uint8Array(await blob.arrayBuffer())).toEqual(MP3);

    // The frame names only the text; the host builds the URL from its own id.
    expect(toHost).toEqual([
      { type: "oa:tts:fetch", reqId: 1, text: "Read this card" },
    ]);
    expect(calls).toHaveLength(1);
    expect(calls[0][0]).toBe("/api/artifacts/abc%2F123/tts");
    expect(calls[0][1].method).toBe("POST");
    expect(calls[0][1].body).toBe('{"text":"Read this card"}');
    expect(calls[0][1].headers).toEqual({
      "content-type": "application/json",
      "x-oa-key": "oak_saved",
    });
    // Zero copy: the reply's buffer is in the transfer list.
    expect(toFrame).toHaveLength(1);
    expect(toFrame[0].msg).toMatchObject({
      type: "oa:tts:reply",
      reqId: 1,
      ok: true,
    });
    expect(toFrame[0].transfer).toEqual([toFrame[0].msg.buffer]);
    expect(toFrame[0].msg.buffer).toBeInstanceOf(ArrayBuffer);
  });

  it("rejects with the server's status and error", async () => {
    const { tts } = bridge("p1", (async () =>
      Response.json(
        { error: "too many requests; wait a minute" },
        { status: 429 },
      )) as unknown as typeof fetch);
    await expect(tts.fetchAudio("x")).rejects.toMatchObject({
      message: "too many requests; wait a minute",
      status: 429,
    });
  });

  it("rejects with status 0 on a network error, and bad text before any message", async () => {
    const { tts, toHost } = bridge("p1", (async () => {
      throw new TypeError("offline");
    }) as unknown as typeof fetch);
    await expect(tts.fetchAudio("x")).rejects.toMatchObject({
      message: "oa.tts: network error",
      status: 0,
    });
    toHost.length = 0;
    await expect(tts.fetchAudio("   ")).rejects.toBeInstanceOf(TypeError);
    await expect(tts.fetchAudio(42)).rejects.toBeInstanceOf(TypeError);
    expect(toHost).toEqual([]);
  });

  it("abort rejects with AbortError, cancels the host fetch and ignores the late answer", async () => {
    let hostSignal: AbortSignal | undefined;
    let release: (r: Response) => void = () => {};
    const { tts, toHost, toFrame } = bridge("p1", ((
      _url: string,
      init: RequestInit,
    ) => {
      hostSignal = init.signal as AbortSignal;
      return new Promise<Response>((resolve) => {
        release = resolve;
      });
    }) as unknown as typeof fetch);

    const ac = new AbortController();
    const first = tts.fetchAudio("card one", { signal: ac.signal });
    await new Promise((r) => setTimeout(r, 0));
    ac.abort();
    await expect(first).rejects.toMatchObject({ name: "AbortError" });
    await new Promise((r) => setTimeout(r, 0));
    expect(toHost.map((m) => m.type)).toEqual(["oa:tts:fetch", "oa:tts:abort"]);
    expect(hostSignal?.aborted).toBe(true);

    // The stale answer for card one arrives after card two was asked for:
    // card two must not resolve with it.
    const stale = release;
    const second = tts.fetchAudio("card two");
    let settled = false;
    second.then(
      () => {
        settled = true;
      },
      () => {
        settled = true;
      },
    );
    await new Promise((r) => setTimeout(r, 0));
    stale(new Response(new Uint8Array([9, 9, 9])));
    await new Promise((r) => setTimeout(r, 0));
    expect(settled).toBe(false);
    release(new Response(MP3));
    expect(new Uint8Array(await (await second).arrayBuffer())).toEqual(MP3);
    expect(toFrame.map((m) => m.msg.reqId)).not.toContain(1);

    const done = new AbortController();
    done.abort();
    await expect(
      tts.fetchAudio("x", { signal: done.signal }),
    ).rejects.toMatchObject({ name: "AbortError" });
  });

  it("the 60 s frame timeout rejects and tells the host to drop the request", async () => {
    const sent: unknown[] = [];
    const timers: Array<{ fn: () => void; ms: number }> = [];
    const win: Record<string, unknown> = {
      addEventListener: () => {},
      parent: { postMessage: (m: unknown) => sent.push(m) },
    };
    new Function("window", "setTimeout", "clearTimeout", FRAME_TTS_SCRIPT)(
      win,
      (fn: () => void, ms: number) => timers.push({ fn, ms }),
      () => {},
    );
    const call = (
      win.oa as { tts: { fetchAudio(t: string): Promise<Blob> } }
    ).tts.fetchAudio("slow card");
    expect(timers.map((t) => t.ms)).toEqual([60000]);
    timers[0].fn();
    await expect(call).rejects.toThrow("no answer from the viewer");
    expect(sent).toEqual([
      { type: "oa:tts:fetch", reqId: 1, text: "slow card" },
      { type: "oa:tts:abort", reqId: 1 },
    ]);
  });

  it("the host ignores messages that are not from its own frame", async () => {
    const calls: unknown[] = [];
    const { hostListeners } = bridge("p1", (async (...a: unknown[]) => {
      calls.push(a);
      return new Response(MP3);
    }) as unknown as typeof fetch);
    for (const fn of hostListeners) {
      fn({
        source: { not: "the frame" },
        data: { type: "oa:tts:fetch", reqId: 1, text: "x" },
      });
    }
    await new Promise((r) => setTimeout(r, 0));
    expect(calls).toEqual([]);
  });

  it("is served in the viewer without touching either CSP", async () => {
    const page = await publish({ content: "<script>1</script>" });
    const frame = await call(`/a/${page.id}/frame`);
    const html = await frame.text();
    const shim = html.indexOf("oa.tts={");
    expect(shim).toBeGreaterThan(html.indexOf("oa.db={"));
    expect(shim).toBeLessThan(html.indexOf("<body>"));
    expect(html.slice(0, html.indexOf("</head>"))).not.toContain("fetch(");
    const frameCsp = frame.headers.get("content-security-policy") ?? "";
    expect(frameCsp).toContain("connect-src 'none'");
    expect(frameCsp).toContain("media-src data: blob:");
    expect(frameCsp).not.toContain("elevenlabs");

    const host = await call(`/a/${page.id}`);
    const hostHtml = await host.text();
    const start = hostHtml.indexOf('var TTS="/api/artifacts/"');
    expect(start).toBeGreaterThan(-1);
    const relay = hostHtml.slice(start, hostHtml.indexOf("</script>", start));
    expect(relay).toContain(`encodeURIComponent("${page.id}")+"/tts"`);
    expect(relay).toContain("if(!f||e.source!==f.contentWindow)return;");
    for (const field of ["url", "method", "path", "endpoint", "headers"]) {
      expect(relay).not.toContain(`m.${field}`);
    }
    const hostCsp = host.headers.get("content-security-policy") ?? "";
    expect(hostCsp).toContain("connect-src 'self'");
    expect(hostCsp).not.toContain("elevenlabs");
  });
});
