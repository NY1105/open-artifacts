import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { annotationsApi } from "./annotations-api";
import {
  type AppContext,
  api,
  artifactUrl,
  bodyCapFor,
  handoffEnabled,
  liveWsUrl,
  ogImageUrl,
  parseVersionParam,
  resolveMaxContentBytes,
  storeFrom,
} from "./api";
import type { Authorizer } from "./authorizer";
import { defaultAuthorizer, GROUP_PATTERN } from "./authorizer";
import type { VersionMeta } from "./domain";
import { fontFaceCss, materializeFont, parseSlug } from "./fonts";
import { handoffApi, MAX_HANDOFF_REQUEST_BYTES } from "./handoff-api";
import {
  brandFor,
  brandHomepage,
  hasBrandConfig,
  statusThemeFor,
} from "./home";
import { keyRateLimit, keysApi } from "./keys";
import { liveApi } from "./live-api";
import { renderOgCardPng } from "./og";
import {
  buildBlankDocumentHtml,
  ensureScratchpad,
  SCRATCHPAD_ID,
  SCRATCHPAD_PATH,
  sketchpadApi,
} from "./sketchpad";
import { stateApi } from "./state-api";
import type { ArtifactRecord, ArtifactStore } from "./store";
import { ttsApi } from "./tts-api";
import {
  badVersionPage,
  directoryPage,
  frameDocument,
  generateNonce,
  hostHeaders,
  hostShell,
  keyShell,
  notFoundPage,
  unlockShell,
  userContentHeaders,
} from "./wrap";

// Content-less resolve for the host page: the host never renders the
// artifact body (the frame sub-route does, and reads it once itself after
// authorizeView), so pulling the ≤4 MiB body into worker memory here only
// to drop it would double the storage read on every plain-artifact view.
// The host needs only the per-version encrypted flag to pick the unlock
// shell vs the frame shell.
type ResolvedRecord =
  | {
      ok: true;
      record: ArtifactRecord;
      version: number;
      encrypted: boolean;
      versions: VersionMeta[];
    }
  | { ok: false; status: 400 | 404; badVersion: boolean };

async function resolveRecord(
  store: ArtifactStore,
  id: string,
  rawVersion: string | undefined,
): Promise<ResolvedRecord> {
  const record = await store.get(id);
  if (record === null) return { ok: false, status: 404, badVersion: false };

  const version = parseVersionParam(rawVersion, record.currentVersion);
  if (typeof version !== "number") {
    return {
      ok: false,
      status: version.status,
      badVersion: version.status === 400,
    };
  }

  const versions = await store.listVersions(record.id);
  const viewed = versions.find((v) => v.version === version);
  if (viewed === undefined) {
    return { ok: false, status: 404, badVersion: false };
  }
  const meta = await store.getContentMeta(record.id, version);
  if (meta === null) {
    return { ok: false, status: 404, badVersion: false };
  }
  return {
    ok: true,
    record,
    version,
    encrypted: meta.encrypted,
    versions,
  };
}

const WEB_FONT_CACHE_HEADERS = {
  "cache-control": "public, max-age=31536000, immutable",
  "x-content-type-options": "nosniff",
} as const;

export function createApp(
  authorizer: Authorizer = defaultAuthorizer,
): Hono<AppContext> {
  const app = new Hono<AppContext>();

  // Keep the whole instance out of search results. Every response (viewer,
  // API, OG images, static assets via the notFound fallback below) passes
  // through here. Deliberately no robots.txt Disallow: a crawler that can't
  // fetch a page never sees its noindex.
  app.use("*", async (c, next) => {
    await next();
    // A 101 carries a WebSocket that copying the Response would drop.
    if (c.res.status === 101) return;
    const res = new Response(c.res.body, c.res);
    res.headers.set("x-robots-tag", "noindex, nofollow");
    c.res = res;
  });

  app.use("*", async (c, next) => {
    c.set("authorizer", authorizer);
    await next();
  });

  // Hard cap on every API request body. The routes' own Content-Length checks
  // see nothing when a body is streamed without that header (chunked), and
  // would then buffer it whole; this counts the bytes as they arrive.
  app.use("/api/*", (c, next) =>
    bodyLimit({
      // Only the handoff upload itself gets the larger cap.
      maxSize:
        c.req.method === "POST" &&
        /^\/api\/artifacts\/[^/]+\/handoffs$/.test(c.req.path)
          ? MAX_HANDOFF_REQUEST_BYTES
          : bodyCapFor(resolveMaxContentBytes(c.env)),
      onError: (c) => c.json({ error: "request body too large" }, 413),
    })(c, next),
  );

  // Access keys (src/keys.ts): 429 for too many wrong keys, then the
  // /api/key + owner-only /api/keys routes.
  app.use("*", keyRateLimit);
  app.route("/api", keysApi);

  // Live edit routes (WS upgrade + agent poll/reply). 404 when the
  // deploy did not bind LIVE_DO; otherwise self-contained under /api/artifacts/:id/live*.
  app.route("/api", liveApi);
  // Handoff recording routes (list/create/media/events/delete). 404 when the
  // deploy did not set OPEN_ARTIFACTS_HANDOFF=1; otherwise under /api/artifacts/:id/handoffs*.
  app.route("/api", handoffApi);
  // Server-stored page state (oa.db). 404 unless the page opted in.
  app.route("/api", stateApi);
  // Read-aloud audio (oa.tts). 503 unless the deploy set the ElevenLabs key.
  app.route("/api", ttsApi);
  // Whole-document drawing strokes + quote/point comments.
  app.route("/api", annotationsApi);
  // Built-in Blank Canvas (Sketch & Type) creation route (/api/blank).
  app.route("/api", sketchpadApi);
  app.route("/api", api);

  // The root opens the artifact list; the doc page lives at /docs.
  // Preserve query parameters such as ?team=design so direct team links work.
  app.get("/", (c) => {
    const query = new URL(c.req.url).search;
    return c.redirect(`/a/${query}`, 302);
  });
  app.get("/t/:team", (c) => {
    const team = c.req.param("team").trim().toLowerCase();
    if (!GROUP_PATTERN.test(team)) {
      const nonce = generateNonce();
      return new Response(
        notFoundPage(brandFor(c.env), statusThemeFor(c.env)),
        { status: 404, headers: hostHeaders(nonce) },
      );
    }
    return c.redirect(`/a/?team=${encodeURIComponent(team)}`, 302);
  });
  app.get("/t/:team/", (c) => {
    const team = c.req.param("team").trim().toLowerCase();
    if (!GROUP_PATTERN.test(team)) {
      const nonce = generateNonce();
      return new Response(
        notFoundPage(brandFor(c.env), statusThemeFor(c.env)),
        { status: 404, headers: hostHeaders(nonce) },
      );
    }
    return c.redirect(`/a/?team=${encodeURIComponent(team)}`, 302);
  });
  app.get("/sketchpad", (c) => c.redirect(SCRATCHPAD_PATH, 302));

  app.get("/docs", async (c) => {
    // The doc is public/index.html, which the asset server serves at "/".
    const asset = await c.env.ASSETS.fetch(
      new Request(new URL("/", c.req.url), c.req.raw),
    );
    if (!hasBrandConfig(c.env)) return asset;
    if (!(asset.headers.get("content-type") ?? "").includes("text/html"))
      return asset;
    return brandHomepage(asset, c.env);
  });

  app.get("/fonts/:slug{[a-z0-9-]+\\.(?:woff2|css)}", async (c) => {
    if (c.env.OPEN_ARTIFACTS_WEB_FONTS !== "1") {
      return new Response("not found", { status: 404 });
    }
    const raw = c.req.param("slug") ?? "";
    if (raw.endsWith(".css")) {
      const slug = raw.slice(0, -".css".length);
      const css = fontFaceCss(slug);
      if (css === null) {
        return new Response("not found", { status: 404 });
      }
      return new Response(css, {
        headers: {
          "content-type": "text/css; charset=utf-8",
          ...WEB_FONT_CACHE_HEADERS,
        },
      });
    }
    const slug = raw.slice(0, -".woff2".length);
    if (parseSlug(slug) === null) {
      return new Response("not found", { status: 404 });
    }
    const bytes = await materializeFont(slug, c.env);
    if (bytes === null) {
      return new Response("not found", { status: 404 });
    }
    return new Response(bytes, {
      headers: {
        "content-type": "font/woff2",
        ...WEB_FONT_CACHE_HEADERS,
      },
    });
  });

  app.get("/vendor/mermaid.runtime.js", async (c) => {
    const asset = await c.env.ASSETS.fetch(
      new Request(`${new URL(c.req.url).origin}/vendor/mermaid.runtime.js`),
    );
    if (!asset.ok) {
      return new Response("not found", { status: 404 });
    }
    return new Response(asset.body, {
      headers: {
        "content-type": "text/javascript; charset=utf-8",
        "cache-control":
          "public, max-age=3600, must-revalidate, stale-while-revalidate=86400",
        "x-content-type-options": "nosniff",
      },
    });
  });

  // Self-hosted MediaPipe Selfie Segmentation assets for the handoff webcam
  // portrait-blur (scripts/vendor-mediapipe.mjs -> public/vendor/mediapipe/*).
  // Served same-origin so the host CSP (script-src 'self', connect-src 'self')
  // covers the JS + WASM loads with no CDN allowlist. The .wasm needs
  // application/wasm + nosniff or the browser refuses to instantiate it.
  app.get("/vendor/mediapipe/*", async (c) => {
    const path = new URL(c.req.url).pathname;
    const asset = await c.env.ASSETS.fetch(
      new Request(`${new URL(c.req.url).origin}${path}`),
    );
    if (!asset.ok) {
      return new Response("not found", { status: 404 });
    }
    const mime = path.endsWith(".wasm")
      ? "application/wasm"
      : path.endsWith(".js")
        ? "text/javascript; charset=utf-8"
        : path.endsWith(".data")
          ? "application/octet-stream"
          : path.endsWith(".tflite")
            ? "application/octet-stream"
            : path.endsWith(".binarypb")
              ? "application/octet-stream"
              : "application/octet-stream";
    return new Response(asset.body, {
      headers: {
        "content-type": mime,
        "cache-control":
          "public, max-age=86400, must-revalidate, stale-while-revalidate=604800",
        "x-content-type-options": "nosniff",
      },
    });
  });

  app.get("/a/:id", async (c) => {
    const store = storeFrom(c);
    const brand = brandFor(c.env);
    const branded = hasBrandConfig(c.env);
    const statusTheme = statusThemeFor(c.env);
    const rawVersion = c.req.query("v");
    const nonce = generateNonce();
    const id = c.req.param("id");
    if (id === SCRATCHPAD_ID) {
      await ensureScratchpad(c);
    }
    const resolved = await resolveRecord(store, id, rawVersion);

    if (!resolved.ok) {
      const page = resolved.badVersion
        ? badVersionPage(brand, statusTheme)
        : notFoundPage(brand, statusTheme);
      return new Response(page, {
        status: resolved.status,
        headers: hostHeaders(nonce),
      });
    }

    if (
      !(await c
        .get("authorizer")
        .authorizeView(c, resolved.record, resolved.version))
    ) {
      // A public page an authorizer hides (e.g. an old version) stays 404.
      if (resolved.record.visibility === "public") {
        return new Response(notFoundPage(brand, statusTheme), {
          status: 404,
          headers: hostHeaders(nonce),
        });
      }
      // Key-gated page: a navigation carries no X-OA-Key header, so serve
      // the key shell. It holds no artifact data; its script fetches /raw
      // with the saved or typed key (src/keys.ts).
      const page = keyShell({
        brand,
        branded,
        brandUrl: c.env.BRAND_URL ?? null,
        artifactId: resolved.record.id,
        format: resolved.record.format,
        version: rawVersion ?? null,
        nonce,
      });
      return new Response(page, { status: 401, headers: hostHeaders(nonce) });
    }

    const { record, version, encrypted } = resolved;
    const authorizer = c.get("authorizer");
    const versions: VersionMeta[] = [];
    for (const candidate of resolved.versions) {
      if (await authorizer.authorizeView(c, record, candidate.version)) {
        versions.push(candidate);
      }
    }
    const canManage = await authorizer.canManage(c, record);
    const url = artifactUrl(c, record.id);
    const ogImage = ogImageUrl(c, record.id);
    const brandUrl = c.env.BRAND_URL ?? null;
    const frameSrc = `/a/${record.id}/frame${rawVersion !== undefined ? `?v=${encodeURIComponent(rawVersion)}` : ""}`;

    if (encrypted) {
      const content = await store.getContent(record.id, version);
      if (content === null || content.encrypted === null) {
        return new Response(notFoundPage(brand, statusTheme), {
          status: 404,
          headers: hostHeaders(nonce),
        });
      }
      const page = unlockShell({
        title: record.title,
        number: record.number,
        description: record.description,
        favicon: record.favicon,
        format: record.format,
        url,
        ogImage,
        brand,
        branded,
        brandUrl,
        artifactId: record.id,
        locked: record.encrypted,
        envelope: { ...content.encrypted, ciphertext: content.body },
        nonce,
        versions,
        currentVersion: version,
        canManage,
        visibility: record.visibility,
      });
      return new Response(page, { headers: hostHeaders(nonce) });
    }

    const page = hostShell({
      title: record.title,
      number: record.number,
      description: record.description,
      favicon: record.favicon,
      url,
      ogImage,
      brand,
      branded,
      brandUrl,
      artifactId: record.id,
      locked: record.encrypted,
      frameSrc,
      nonce,
      versions,
      currentVersion: version,
      canManage,
      visibility: record.visibility,
      liveEnabled: c.env.LIVE_DO !== undefined,
      liveWsUrl:
        rawVersion !== undefined
          ? `${liveWsUrl(c, record.id)}?v=${encodeURIComponent(rawVersion)}`
          : liveWsUrl(c, record.id),
      handoffEnabled: handoffEnabled(c),
      handoffs: handoffEnabled(c)
        ? (await store.listHandoffs(record.id)).filter((handoff) =>
            versions.some((candidate) => candidate.version === handoff.version),
          )
        : [],
    });
    return new Response(page, { headers: hostHeaders(nonce) });
  });

  // "/a/<id>/" is a common copy-paste form; send it to the canonical URL.
  app.get("/a/:id/", (c) => {
    const query = new URL(c.req.url).search;
    return c.redirect(`/a/${c.req.param("id")}${query}`, 301);
  });

  app.get("/a/:id/frame", async (c) => {
    // Mirror /raw: authorize before reading body so private denials never
    // touch R2 content (resolve-then-auth would still load ciphertext).
    const store = storeFrom(c);
    const webFonts = c.env.OPEN_ARTIFACTS_WEB_FONTS === "1";
    const nonce = generateNonce();
    const id = c.req.param("id");
    if (id === SCRATCHPAD_ID) {
      await ensureScratchpad(c);
    }
    const record = await store.get(id);
    if (record === null) {
      return new Response("not found", { status: 404 });
    }
    const version = parseVersionParam(c.req.query("v"), record.currentVersion);
    if (typeof version !== "number") {
      return new Response("not found", { status: version.status });
    }
    if (!(await c.get("authorizer").authorizeView(c, record, version))) {
      return new Response("not found", { status: 404 });
    }

    const content = await store.getContent(record.id, version);
    if (content === null || content.encrypted !== null) {
      return new Response("not found", { status: 404 });
    }

    // Serve the live Blank Canvas template for the pinned scratchpad so UI
    // updates take effect immediately while D1 state/annotations persist.
    const body =
      record.id === SCRATCHPAD_ID && version === record.currentVersion
        ? buildBlankDocumentHtml({ isPinned: true })
        : content.body;

    const page = frameDocument({
      format: record.format,
      content: body,
      nonce,
      handoffEnabled: handoffEnabled(c),
    });
    return new Response(page, {
      headers: userContentHeaders({
        sandbox: true,
        contentType: "text/html; charset=utf-8",
        webFonts,
        nonce,
        origin: new URL(c.req.url).origin,
      }),
    });
  });

  app.get("/og/:id", async (c) => {
    const store = storeFrom(c);
    const brand = brandFor(c.env);
    const record = await store.get(c.req.param("id"));
    if (record === null) {
      return new Response("not found", { status: 404 });
    }
    // Collapse a denied view to the same 404 as a missing artifact so /og
    // cannot confirm a private artifact's existence (matches /raw, /frame,
    // and the host route). The isPublic gate below still holds: even an
    // authorized non-public view renders a brand-only card, so a private
    // title never lands in the shared OG cache.
    if (!(await c.get("authorizer").authorizeView(c, record))) {
      return new Response("not found", { status: 404 });
    }
    let png: Uint8Array;
    try {
      const isPublic = record.visibility === "public";
      png = await renderOgCardPng({
        title: isPublic ? record.title : brand.name,
        description: isPublic ? record.description : "",
        brand,
      });
    } catch (error) {
      console.error("og render failed", error);
      return new Response("og render failed", { status: 500 });
    }
    return new Response(png, {
      headers: {
        "content-type": "image/png",
        "cache-control": "public, max-age=300",
        "content-security-policy": "default-src 'none'",
        "x-content-type-options": "nosniff",
      },
    });
  });

  // The artifact list lives at its collection path. Rows come from
  // GET /api/artifacts with a key; the HTML never holds one.
  app.get("/a", (c) => c.redirect("/a/", 308));
  app.get("/a/", (c) => {
    const nonce = generateNonce();
    return new Response(
      directoryPage({
        brand: brandFor(c.env),
        branded: hasBrandConfig(c.env),
        brandUrl: c.env.BRAND_URL ?? null,
        nonce,
      }),
      { headers: hostHeaders(nonce) },
    );
  });

  app.get("/health", (c) => c.json({ ok: true }));

  // run_worker_first is true, so static assets reach the Worker too and pick
  // up the headers above; anything no route claims is served from public/.
  app.notFound((c) => c.env.ASSETS.fetch(c.req.raw));

  return app;
}
