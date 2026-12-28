// Read-aloud audio for a page: oa.tts.fetchAudio(text) in the frame asks the
// host page over postMessage (wrap.ts); the host calls this route. The
// ElevenLabs key stays here; the page gets only the MP3.
//
// POST /api/artifacts/:id/tts  { text }  ->  200 audio/mpeg, X-TTS-Cache: HIT|MISS
//
// Same voice and model as Gambi Board's /api/tts read-aloud button.
// Off (503) unless the deploy sets the ELEVENLABS_API_KEY secret AND binds
// TTS_LIMITER (per client IP) and TTS_GLOBAL_LIMITER (the whole deploy): a
// public route that spends money never runs without a spend cap.
// Password pages get 403: the server only holds their ciphertext, so it
// cannot tell an unlocked viewer from anyone else.
import { Hono } from "hono";
import type { AppContext } from "./api";
import { storeFrom } from "./api";
import { sha256Hex } from "./tokens";

export const TTS_MAX_CHARS = 8000;
export const TTS_MODEL = "eleven_v4_turbo";
// "Maisie - Friendly Casual Neighbor".
export const TTS_VOICE = "QtY3JBOUKEB5xzrRfOKc";
// 8000 chars as JSON: at most 6 each (\uXXXX) plus the wrapper.
const MAX_TTS_BODY_CHARS = 64 * 1024;

const TTS_UPSTREAM_TIMEOUT_MS = 30_000;

const NO_STORE = { "cache-control": "private, no-store" };

// Public pages share one cache. A gated page keeps its own, so a public page
// cannot probe (HIT or MISS) which texts a gated page has spoken.
export const ttsCacheKey = async (
  text: string,
  page: { id: string; visibility: string },
): Promise<string> =>
  `tts/v1/${TTS_MODEL}/${TTS_VOICE}/${
    page.visibility === "public" ? "pub" : `gated/${page.id}`
  }/${await sha256Hex(text)}.mp3`;

function audio(body: BodyInit, cache: "HIT" | "MISS"): Response {
  return new Response(body, {
    headers: {
      "content-type": "audio/mpeg",
      // The audio for a text never changes. private: a gated page's audio
      // must not sit in a shared cache.
      "cache-control": "private, max-age=604800, immutable",
      "x-content-type-options": "nosniff",
      "x-tts-cache": cache,
    },
  });
}

export const ttsApi = new Hono<AppContext>();

ttsApi.post("/artifacts/:id/tts", async (c) => {
  // Only the viewer's own host page calls this, so the request must prove it
  // is a same-origin browser request. A client that sends neither header
  // (curl) is refused.
  const site = c.req.header("sec-fetch-site");
  const origin = c.req.header("origin");
  const sameOrigin =
    (site === "same-origin" || site === undefined) &&
    (origin === new URL(c.req.url).origin || origin === undefined) &&
    (site !== undefined || origin !== undefined);
  if (!sameOrigin) {
    return c.json(
      { error: "only the viewer page may call this" },
      403,
      NO_STORE,
    );
  }
  const apiKey = c.env.ELEVENLABS_API_KEY;
  const limiter = c.env.TTS_LIMITER;
  const globalLimiter = c.env.TTS_GLOBAL_LIMITER;
  if (!apiKey || !limiter || !globalLimiter) {
    return c.json({ error: "TTS not configured" }, 503, NO_STORE);
  }
  // Same 404 for "no such page" and "you may not view it" (as page state):
  // a gated page's existence does not leak.
  const record = await storeFrom(c).get(c.req.param("id"));
  if (
    record === null ||
    !(await c.get("authorizer").authorizeView(c, record))
  ) {
    return c.json({ error: "artifact not found" }, 404, NO_STORE);
  }
  if (record.encrypted) {
    return c.json(
      { error: "TTS is not available on password pages" },
      403,
      NO_STORE,
    );
  }
  if (!/^application\/json\b/i.test(c.req.header("content-type") ?? "")) {
    return c.json(
      { error: "content-type must be application/json" },
      415,
      NO_STORE,
    );
  }
  // The /api body cap is sized for page content; this route needs far less.
  const rawBody = await c.req.text();
  if (rawBody.length > MAX_TTS_BODY_CHARS) {
    return c.json({ error: "request body too large" }, 413, NO_STORE);
  }
  let body: unknown;
  try {
    body = JSON.parse(rawBody);
  } catch {
    return c.json({ error: "request body must be JSON" }, 400, NO_STORE);
  }
  const raw =
    body !== null && typeof body === "object"
      ? (body as { text?: unknown }).text
      : undefined;
  const text = typeof raw === "string" ? raw.normalize("NFC").trim() : "";
  if (!text) return c.json({ error: "text is required" }, 400, NO_STORE);
  if (text.length > TTS_MAX_CHARS) {
    return c.json(
      { error: `text over ${TTS_MAX_CHARS} characters` },
      400,
      NO_STORE,
    );
  }

  const key = await ttsCacheKey(text, record);
  const cached = await c.env.CONTENT.get(key);
  if (cached !== null) return audio(cached.body, "HIT");

  // Only a miss costs money, so only a miss counts against the limits. The
  // per-IP limit runs first: a refused client does not use up the global one.
  const ip = c.req.header("cf-connecting-ip") ?? "unknown";
  if (
    !(await limiter.limit({ key: ip })).success ||
    !(await globalLimiter.limit({ key: "global" })).success
  ) {
    return c.json({ error: "too many requests; wait a minute" }, 429, NO_STORE);
  }
  let bytes: ArrayBuffer;
  try {
    const upstream = await fetch(
      `https://api.elevenlabs.io/v1/text-to-speech/${TTS_VOICE}?output_format=mp3_44100_128`,
      {
        method: "POST",
        headers: {
          "xi-api-key": apiKey,
          "content-type": "application/json",
          accept: "audio/mpeg",
        },
        body: JSON.stringify({ text, model_id: TTS_MODEL }),
        signal: AbortSignal.timeout(TTS_UPSTREAM_TIMEOUT_MS),
      },
    );
    if (!upstream.ok) {
      console.error(
        `tts: ElevenLabs ${upstream.status} ${(await upstream.text()).slice(0, 300)}`,
      );
      return c.json(
        { error: "tts_failed", status: upstream.status },
        502,
        NO_STORE,
      );
    }
    // ponytail: buffered, not streamed, so the bytes can be stored. Tee the
    // stream if first-play latency on long texts matters.
    bytes = await upstream.arrayBuffer();
  } catch (error) {
    // Network error or timeout. Only the error's name is logged.
    console.error(`tts: ElevenLabs fetch failed: ${(error as Error)?.name}`);
    return c.json({ error: "tts_failed", status: 0 }, 502, NO_STORE);
  }
  if (bytes.byteLength === 0) {
    return c.json({ error: "tts_failed", status: 200 }, 502, NO_STORE);
  }
  // The audio is paid for: store it even if the client goes away first.
  const stored = c.env.CONTENT.put(key, bytes, {
    httpMetadata: { contentType: "audio/mpeg" },
  });
  let ctx: { waitUntil(p: Promise<unknown>): void } | null = null;
  try {
    ctx = c.executionCtx;
  } catch {
    // No ExecutionContext (app.fetch called without one).
  }
  if (ctx) ctx.waitUntil(stored);
  else await stored;
  return audio(bytes, "MISS");
});
