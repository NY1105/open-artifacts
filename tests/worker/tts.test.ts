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
  init: RequestInit & { key?: string } = {},
  bindings: Bindings = testEnv,
) =>
  call(
    `/api/artifacts/${id}/tts`,
    { method: "POST", body: JSON.stringify(body), ...init },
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
  it("answers 503 unless both the key and the limiter are configured", async () => {
    const upstream = mockElevenLabs();
    const page = await publish();
    for (const missing of ["ELEVENLABS_API_KEY", "TTS_LIMITER"] as const) {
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

  it("keeps a gated page's gate: 403 without a key, audio with one", async () => {
    const upstream = mockElevenLabs();
    const page = await publish({ visibility: "org", orgId: "team" });
    const text = fresh("gated");
    expect((await speak(page.id, { text })).status).toBe(403);
    expect((await speak(page.id, { text }, { key: rand("wrong") })).status)
      // A wrong key is a 401/403 from the key layer, never audio.
      .toBeGreaterThanOrEqual(401);
    expect(upstream).not.toHaveBeenCalled();
    const ok = await speak(page.id, { text }, { key: VIEWER });
    expect(ok.status).toBe(200);
    expect(upstream).toHaveBeenCalledTimes(1);
  });

  it("refuses cross-site requests and allows same-origin ones", async () => {
    const upstream = mockElevenLabs();
    const page = await publish();
    const text = fresh("origin");
    const crossSite: Record<string, string>[] = [
      { "sec-fetch-site": "cross-site" },
      { "sec-fetch-site": "same-site" },
      { origin: "https://evil.example" },
    ];
    for (const headers of crossSite) {
      expect((await speak(page.id, { text }, { headers })).status).toBe(403);
    }
    expect(upstream).not.toHaveBeenCalled();
    const ok = await speak(
      page.id,
      { text },
      { headers: { "sec-fetch-site": "same-origin", origin: BASE } },
    );
    expect(ok.status).toBe(200);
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
    const key = await ttsCacheKey(text);
    expect(key).toBe(
      `tts/v1/eleven_v4_turbo/QtY3JBOUKEB5xzrRfOKc/${await sha256Hex(text)}.mp3`,
    );
    const stored = await testEnv.CONTENT.get(key);
    expect(
      new Uint8Array((await stored?.arrayBuffer()) ?? new ArrayBuffer(0)),
    ).toEqual(MP3);

    upstream.mockClear();
    // Another page, same text: the cache is shared.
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

  it("rate-limits uncached requests per page and client; cached audio still plays", async () => {
    const upstream = mockElevenLabs();
    const page = await publish();
    const cachedText = fresh("cached");
    expect((await speak(page.id, { text: cachedText })).status).toBe(200);
    upstream.mockClear();

    const keys: string[] = [];
    const limited = {
      ...testEnv,
      TTS_LIMITER: {
        limit: async ({ key }: { key: string }) => {
          keys.push(key);
          return { success: false };
        },
      },
    } as Bindings;
    const headers = { "cf-connecting-ip": "203.0.113.9" };
    const refused = await speak(
      page.id,
      { text: fresh("new") },
      { headers },
      limited,
    );
    expect(refused.status).toBe(429);
    expect(keys).toEqual([`${page.id}:203.0.113.9`]);
    const replay = await speak(
      page.id,
      { text: cachedText },
      { headers },
      limited,
    );
    expect(replay.status).toBe(200);
    expect(replay.headers.get("x-tts-cache")).toBe("HIT");
    expect(upstream).not.toHaveBeenCalled();
  });

  it("the simulated wrangler.jsonc binding allows 30 uncached requests a minute, then 429", async () => {
    mockElevenLabs();
    const page = await publish();
    const real = {
      ...testEnv,
      TTS_LIMITER: (env as Bindings).TTS_LIMITER,
    } as Bindings;
    expect(real.TTS_LIMITER).toBeDefined();
    const statuses: number[] = [];
    for (let i = 0; i < 31; i++) {
      statuses.push(
        (await speak(page.id, { text: fresh(`burst ${i}`) }, {}, real)).status,
      );
    }
    expect(statuses.slice(0, 30)).toEqual(Array(30).fill(200));
    expect(statuses[30]).toBe(429);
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
    expect(await testEnv.CONTENT.get(await ttsCacheKey(text))).toBeNull();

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
