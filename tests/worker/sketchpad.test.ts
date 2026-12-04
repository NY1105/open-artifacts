import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import type { AppContext } from "../../src/api";
import { createApp } from "../../src/app";
import { defaultAuthorizer } from "../../src/authorizer";
import { keyAuthorizer } from "../../src/keys";
import {
  SCRATCHPAD_ID,
  SCRATCHPAD_PATH,
  SCRATCHPAD_TITLE,
} from "../../src/sketchpad";
import { sha256Hex } from "../../src/tokens";
import { escapeHtml } from "../../src/wrap";

const BASE = "http://artifacts.test";
type Bindings = AppContext["Bindings"];
const app = createApp(keyAuthorizer(defaultAuthorizer));

const rand = (tag: string) =>
  `oak_${tag}_${[...crypto.getRandomValues(new Uint8Array(16))]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")}`;

function req(
  path: string,
  bindings: Bindings,
  init: RequestInit = {},
  key?: string,
) {
  const headers = new Headers(init.headers);
  if (key) headers.set("x-oa-key", key);
  return app.fetch(
    new Request(`${BASE}${path}`, { ...init, headers }),
    bindings,
  );
}

describe("Blank Canvas / Sketchpad (open deploy)", () => {
  const openEnv = {
    ...env,
    OWNER_KEY_SHA256: undefined,
    CREATE_TOKEN: undefined,
    KEY_LIMITER: undefined,
    STATE_LIMITER: undefined,
  } as Bindings;

  it("redirects /sketchpad to /a/scratchpad and renders host + frame shells", async () => {
    const redir = await req("/sketchpad", openEnv);
    expect(redir.status).toBe(302);
    expect(redir.headers.get("location")).toBe(SCRATCHPAD_PATH);

    const hostRes = await req(SCRATCHPAD_PATH, openEnv);
    expect(hostRes.status).toBe(200);
    const hostHtml = await hostRes.text();
    expect(hostHtml).toContain(escapeHtml(SCRATCHPAD_TITLE));
    expect(hostHtml).toContain(
      `<a class="oa-nav-sketchpad" href="${SCRATCHPAD_PATH}" aria-current="page"`,
    );
    expect(hostHtml).toContain(`src="${SCRATCHPAD_PATH}/frame"`);
    expect(hostHtml).toContain("oa:blank:create");
    expect(hostHtml).toContain("oa:nav:directory");

    const frameRes = await req(`${SCRATCHPAD_PATH}/frame`, openEnv);
    expect(frameRes.status).toBe(200);
    expect(frameRes.headers.get("content-security-policy")).toContain(
      "connect-src 'none'",
    );
    const frameHtml = await frameRes.text();
    expect(frameHtml).toContain('id="oa-pad-title"');
    expect(frameHtml).toContain('id="oa-pad-body"');
    expect(frameHtml).toContain('id="oa-pad-new"');
    expect(frameHtml).toContain('data-surface-btn="dots"');
    expect(frameHtml).toContain("oa-ann-layer");
    expect(frameHtml).toContain("oa-ann-eraser");
    expect(frameHtml).not.toContain("oa-cm-sel");
  });

  it("pins Blank Canvas at the top of the directory and includes the Navbar button everywhere", async () => {
    const dirRes = await req("/a/", openEnv);
    expect(dirRes.status).toBe(200);
    const dirHtml = await dirRes.text();
    expect(dirHtml).toContain(
      `<a class="oa-nav-sketchpad" href="${SCRATCHPAD_PATH}"`,
    );
    const pinnedIdx = dirHtml.indexOf('id="oa-dir-pinned"');
    const rowsIdx = dirHtml.indexOf('id="oa-dir-rows"');
    expect(pinnedIdx).toBeGreaterThan(-1);
    expect(rowsIdx).toBeGreaterThan(pinnedIdx);
    expect(dirHtml).toContain(escapeHtml(SCRATCHPAD_TITLE));
    expect(dirHtml).toContain('<span class="oa-dir-pin-badge">Pinned</span>');
    expect(dirHtml).toContain('id="oa-dir-new-blank"');

    // Regular artifact viewer also shows the Navbar Sketchpad button (not active).
    const created = (await (
      await req("/api/artifacts", openEnv, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          content: "<p>normal page</p>",
          title: "Normal page",
          favicon: "📄",
        }),
      })
    ).json()) as { id: string };
    const pageHtml = await (await req(`/a/${created.id}`, openEnv)).text();
    expect(pageHtml).toContain(
      `<a class="oa-nav-sketchpad" href="${SCRATCHPAD_PATH}"`,
    );
    expect(pageHtml).not.toContain(
      `<a class="oa-nav-sketchpad" href="${SCRATCHPAD_PATH}" aria-current="page"`,
    );
  });

  it("persists typed document state in D1 and exposes it alongside annotations", async () => {
    const putRes = await req(
      `/api/artifacts/${SCRATCHPAD_ID}/state/document`,
      openEnv,
      {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          value: {
            title: "Architecture Sketch",
            body: "Line one of notes\nLine two with key detail",
            surface: "grid",
          },
        }),
      },
    );
    expect(putRes.status).toBe(200);

    const getRes = await req(
      `/api/artifacts/${SCRATCHPAD_ID}/state/document`,
      openEnv,
    );
    expect(getRes.status).toBe(200);
    const stateBody = (await getRes.json()) as {
      doc: { value: { title: string; body: string; surface: string } };
    };
    expect(stateBody.doc.value).toEqual({
      title: "Architecture Sketch",
      body: "Line one of notes\nLine two with key detail",
      surface: "grid",
    });

    // Add a stroke on the scratchpad and read back combined annotations + document.
    const strokeRes = await req(
      `/api/artifacts/${SCRATCHPAD_ID}/annotations`,
      openEnv,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          kind: "stroke",
          color: "#ef4444",
          width: 3,
          points: [
            { x: 100, y: 120 },
            { x: 220, y: 180 },
          ],
          docWidth: 900,
          docHeight: 1200,
        }),
      },
    );
    expect(strokeRes.status).toBe(201);

    const annRes = await req(
      `/api/artifacts/${SCRATCHPAD_ID}/annotations`,
      openEnv,
    );
    expect(annRes.status).toBe(200);
    const annBody = (await annRes.json()) as {
      artifactId: string;
      document?: { title: string; body: string; surface: string };
      strokes: unknown[];
    };
    expect(annBody.artifactId).toBe(SCRATCHPAD_ID);
    expect(annBody.document).toMatchObject({
      title: "Architecture Sketch",
      body: "Line one of notes\nLine two with key detail",
      surface: "grid",
    });
    expect(annBody.strokes.length).toBeGreaterThanOrEqual(1);
  });

  it("creates standalone blank documents via POST /api/blank", async () => {
    const res = await req("/api/blank", openEnv, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ title: "Sprint Whiteboard" }),
    });
    expect(res.status).toBe(201);
    const created = (await res.json()) as {
      id: string;
      url: string;
      title: string;
    };
    expect(created.id).not.toBe(SCRATCHPAD_ID);
    expect(created.title).toBe("Sprint Whiteboard");
    expect(created.url).toBe(`${BASE}/a/${created.id}`);

    const viewRes = await req(`/a/${created.id}`, openEnv);
    expect(viewRes.status).toBe(200);
    const docRes = await req(
      `/api/artifacts/${created.id}/state/document`,
      openEnv,
    );
    expect(docRes.status).toBe(200);
    const docJson = (await docRes.json()) as {
      doc: { value: { title: string } };
    };
    expect(docJson.doc.value.title).toBe("Sprint Whiteboard");
  });
});

describe("Blank Canvas / Sketchpad auth & owner protections", () => {
  it("protects scratchpad writes and POST /api/blank when OWNER_KEY_SHA256 & CREATE_TOKEN are set", async () => {
    const owner = rand("owner");
    const viewer = rand("viewer");
    const createToken = rand("create");
    const protectedEnv = {
      ...env,
      OWNER_KEY_SHA256: await sha256Hex(owner),
      CREATE_TOKEN: createToken,
      KEY_LIMITER: undefined,
      STATE_LIMITER: undefined,
    } as Bindings;

    // Register a viewer key.
    const keyRes = await req(
      "/api/keys",
      protectedEnv,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          label: "viewer-test",
          scope: { all: true },
          keyHash: await sha256Hex(viewer),
        }),
      },
      owner,
    );
    expect(keyRes.status).toBe(201);

    // Viewing /a/scratchpad stays HTTP 200.
    expect((await req(SCRATCHPAD_PATH, protectedEnv)).status).toBe(200);

    // Unauthenticated state write is rejected (403).
    const anonPut = await req(
      `/api/artifacts/${SCRATCHPAD_ID}/state/document`,
      protectedEnv,
      {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          value: { title: "Blocked", body: "Nope", surface: "dots" },
        }),
      },
    );
    expect(anonPut.status).toBe(403);

    // Viewer key state write is also rejected (403) because stateMode is "owner".
    const viewerPut = await req(
      `/api/artifacts/${SCRATCHPAD_ID}/state/document`,
      protectedEnv,
      {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          value: { title: "Blocked", body: "Nope", surface: "dots" },
        }),
      },
      viewer,
    );
    expect(viewerPut.status).toBe(403);

    // Owner key state write succeeds (200).
    const ownerPut = await req(
      `/api/artifacts/${SCRATCHPAD_ID}/state/document`,
      protectedEnv,
      {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          value: {
            title: "Owner Notes",
            body: "Saved safely",
            surface: "dots",
          },
        }),
      },
      owner,
    );
    expect(ownerPut.status).toBe(200);

    // POST /api/blank rejects anonymous and viewer callers (401).
    expect(
      (
        await req("/api/blank", protectedEnv, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: "{}",
        })
      ).status,
    ).toBe(401);
    expect(
      (
        await req(
          "/api/blank",
          protectedEnv,
          {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: "{}",
          },
          viewer,
        )
      ).status,
    ).toBe(401);

    // Owner key can create a new blank doc (201) and it inherits owner-only stateMode.
    const ownerBlank = await req(
      "/api/blank",
      protectedEnv,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ title: "Owner Blank" }),
      },
      owner,
    );
    expect(ownerBlank.status).toBe(201);
    const { id: blankId } = (await ownerBlank.json()) as { id: string };
    expect(
      (
        await req(`/api/artifacts/${blankId}/state/document`, protectedEnv, {
          method: "PUT",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ value: { title: "x", body: "y" } }),
        })
      ).status,
    ).toBe(403);
    expect(
      (
        await req(
          `/api/artifacts/${blankId}/state/document`,
          protectedEnv,
          {
            method: "PUT",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ value: { title: "x", body: "y" } }),
          },
          owner,
        )
      ).status,
    ).toBe(200);

    // CREATE_TOKEN bearer auth can also create a blank doc (201).
    const tokenBlank = await req("/api/blank", protectedEnv, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${createToken}`,
      },
      body: "{}",
    });
    expect(tokenBlank.status).toBe(201);

    // Directory API excludes the canonical pinned scratchpad from chronological rows.
    const listRes = await req("/api/artifacts", protectedEnv, {}, owner);
    expect(listRes.status).toBe(200);
    const listJson = (await listRes.json()) as {
      artifacts: { id: string }[];
    };
    expect(listJson.artifacts.some((a) => a.id === SCRATCHPAD_ID)).toBe(false);
  });
});
