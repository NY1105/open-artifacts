import { env, exports } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { FRAME_ANNOTATIONS_CSS } from "../../src/annotations-ui";
import { createApp } from "../../src/app";
import { defaultAuthorizer } from "../../src/authorizer";
import { keyAuthorizer, ownerHeaderKey } from "../../src/keys";
import {
  RIBBON_EDGE,
  simplifyStroke,
  strokeRibbonD,
} from "../../src/stroke-geometry";
import { sha256Hex } from "../../src/tokens";

const BASE = "http://artifacts.test";

interface CreateResult {
  id: string;
  url: string;
  writeToken: string;
  version: number;
}

async function createArtifact(
  body: Record<string, unknown> = {},
  headers: Record<string, string> = {},
  appFetch: (req: Request) => Promise<Response> | Response = (req) =>
    exports.default.fetch(req),
): Promise<CreateResult> {
  const res = await appFetch(
    new Request(`${BASE}/api/artifacts`, {
      method: "POST",
      headers: { "content-type": "application/json", ...headers },
      body: JSON.stringify({
        title: "Annotations Test Doc",
        favicon: "✏️",
        content: "<h1>Overview</h1><p>Hello world quote target.</p>",
        ...body,
      }),
    }),
  );
  expect(res.status).toBe(201);
  return (await res.json()) as CreateResult;
}

describe("Annotations CRUD API (/api/artifacts/:id/annotations)", () => {
  it("returns empty comments, strokes, and drawingSvg on a fresh artifact", async () => {
    const created = await createArtifact();
    const res = await exports.default.fetch(
      `${BASE}/api/artifacts/${created.id}/annotations`,
    );
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("private, no-store");
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.artifactId).toBe(created.id);
    expect(body.version).toBe(1);
    expect(body.comments).toEqual([]);
    expect(body.strokes).toEqual([]);
    expect(body.drawingSvg).toBe("");
  });

  // workerd has no CSS engine; computed display is checked in
  // tests/e2e/draw-bar-phone-e2e.mjs.
  it("never forces the hidden draw pill visible, and offers Draw in the header", async () => {
    const created = await createArtifact();
    const page = await (
      await exports.default.fetch(`${BASE}/a/${created.id}`)
    ).text();
    expect(page).toContain('id="oa-header-draw"');
    expect(FRAME_ANNOTATIONS_CSS).toContain(
      "#oa-ann-pill[hidden]{display:none}",
    );
    expect(FRAME_ANNOTATIONS_CSS).not.toMatch(
      /#oa-ann-pill\[data-empty="true"\]\{display:/,
    );
  });

  it("404s for an unknown artifact on GET, POST, PATCH, DELETE", async () => {
    const getRes = await exports.default.fetch(
      `${BASE}/api/artifacts/missing123456/annotations`,
    );
    expect(getRes.status).toBe(404);
    const postRes = await exports.default.fetch(
      new Request(`${BASE}/api/artifacts/missing123456/annotations`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ kind: "comment", text: "hi", x: 10, y: 20 }),
      }),
    );
    expect(postRes.status).toBe(404);
    const delRes = await exports.default.fetch(
      new Request(`${BASE}/api/artifacts/missing123456/annotations/nope`, {
        method: "DELETE",
      }),
    );
    expect(delRes.status).toBe(404);
  });

  it("creates strokes and quote comments, computes bbox & drawingSvg, edits, and deletes", async () => {
    const created = await createArtifact();

    // 1. Create a drawing stroke
    const strokeRes = await exports.default.fetch(
      new Request(`${BASE}/api/artifacts/${created.id}/annotations`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          kind: "stroke",
          color: "#ef4444",
          width: 4,
          points: [
            { x: 100.12, y: 200.45 },
            { x: 150.56, y: 240.04 },
            { x: 220, y: 280.5 },
          ],
          section: "Overview",
          docWidth: 1200,
          docHeight: 2400,
        }),
      }),
    );
    expect(strokeRes.status).toBe(201);
    const strokeBody = (await strokeRes.json()) as {
      id: string;
      deleteToken: string;
      annotation: {
        id: string;
        kind: string;
        color: string;
        width: number;
        bbox: { x: number; y: number; width: number; height: number };
        section: string;
      };
      drawingSvg: string;
    };
    expect(strokeBody.id).toBe(strokeBody.annotation.id);
    expect(strokeBody.deleteToken).toBeTruthy();
    expect(strokeBody.annotation.bbox).toEqual({
      x: 100.1,
      y: 200.5,
      width: 119.9,
      height: 80,
    });
    expect(strokeBody.drawingSvg).toContain("<svg ");
    expect(strokeBody.drawingSvg).toContain('stroke="#ef4444"');

    // 2. Create a quote comment
    const commentRes = await exports.default.fetch(
      new Request(`${BASE}/api/artifacts/${created.id}/annotations`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          kind: "comment",
          quote: "Hello world <script>alert(1)</script>",
          text: "Clarify this section & add metrics",
          section: "Overview",
          x: 320,
          y: 410,
          docWidth: 1200,
          docHeight: 2400,
        }),
      }),
    );
    expect(commentRes.status).toBe(201);
    const commentBody = (await commentRes.json()) as {
      id: string;
      deleteToken: string;
      annotation: { id: string; quote: string; text: string };
      drawingSvg: string;
    };
    expect(commentBody.annotation.quote).toBe(
      "Hello world <script>alert(1)</script>",
    );
    // SVG must XML-escape untrusted quote/comment content
    expect(commentBody.drawingSvg).not.toContain("<script>");
    expect(commentBody.drawingSvg).toContain("&lt;script&gt;");
    expect(commentBody.drawingSvg).toContain('data-comment-index="1"');

    // 3. GET returns both
    const listRes = await exports.default.fetch(
      `${BASE}/api/artifacts/${created.id}/annotations`,
    );
    expect(listRes.status).toBe(200);
    const list = (await listRes.json()) as {
      strokes: unknown[];
      comments: Array<{ id: string; text: string }>;
      drawingSvg: string;
    };
    expect(list.strokes).toHaveLength(1);
    expect(list.comments).toHaveLength(1);
    expect(list.drawingSvg).toContain("<path ");
    expect(list.drawingSvg).toContain('data-comment-index="1"');

    // 4. PATCH comment requires valid token (401 missing, 403 wrong, 200 valid)
    const patchNoAuth = await exports.default.fetch(
      new Request(
        `${BASE}/api/artifacts/${created.id}/annotations/${commentBody.id}`,
        {
          method: "PATCH",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ text: "Unauthorized edit" }),
        },
      ),
    );
    expect(patchNoAuth.status).toBe(401);

    const patchWrong = await exports.default.fetch(
      new Request(
        `${BASE}/api/artifacts/${created.id}/annotations/${commentBody.id}`,
        {
          method: "PATCH",
          headers: {
            "content-type": "application/json",
            authorization: "Bearer wt_wrongtoken123456",
          },
          body: JSON.stringify({ text: "Wrong token edit" }),
        },
      ),
    );
    expect(patchWrong.status).toBe(403);

    const patchOk = await exports.default.fetch(
      new Request(
        `${BASE}/api/artifacts/${created.id}/annotations/${commentBody.id}`,
        {
          method: "PATCH",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${commentBody.deleteToken}`,
          },
          body: JSON.stringify({ text: "Updated comment text" }),
        },
      ),
    );
    expect(patchOk.status).toBe(200);
    const patched = (await patchOk.json()) as {
      annotation: { text: string };
    };
    expect(patched.annotation.text).toBe("Updated comment text");

    // 5. DELETE stroke requires valid deleteToken or owner writeToken
    const delNoAuth = await exports.default.fetch(
      new Request(
        `${BASE}/api/artifacts/${created.id}/annotations/${strokeBody.id}`,
        { method: "DELETE" },
      ),
    );
    expect(delNoAuth.status).toBe(401);

    const delOk = await exports.default.fetch(
      new Request(
        `${BASE}/api/artifacts/${created.id}/annotations/${strokeBody.id}`,
        {
          method: "DELETE",
          headers: { authorization: `Bearer ${strokeBody.deleteToken}` },
        },
      ),
    );
    expect(delOk.status).toBe(200);

    // 6. Owner writeToken can clear remaining annotations
    const clearOk = await exports.default.fetch(
      new Request(`${BASE}/api/artifacts/${created.id}/annotations`, {
        method: "DELETE",
        headers: { authorization: `Bearer ${created.writeToken}` },
      }),
    );
    expect(clearOk.status).toBe(200);
    const clearJson = (await clearOk.json()) as {
      deleted: number;
      drawingSvg: string;
    };
    expect(clearJson.deleted).toBe(1);
    expect(clearJson.drawingSvg).toBe("");
  });

  it("supports batch POST and token-authorized batch clear for non-owners", async () => {
    const created = await createArtifact();
    const res = await exports.default.fetch(
      new Request(`${BASE}/api/artifacts/${created.id}/annotations`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          items: [
            {
              kind: "stroke",
              points: [
                { x: 10, y: 10 },
                { x: 50, y: 50 },
              ],
            },
            {
              kind: "comment",
              quote: "",
              text: "Diagram pin note",
              x: 200,
              y: 300,
            },
          ],
        }),
      }),
    );
    expect(res.status).toBe(201);
    const body = (await res.json()) as {
      annotations: Array<{ id: string }>;
      deleteTokens: Record<string, string>;
    };
    expect(body.annotations).toHaveLength(2);

    const clearRes = await exports.default.fetch(
      new Request(`${BASE}/api/artifacts/${created.id}/annotations`, {
        method: "DELETE",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ tokens: body.deleteTokens }),
      }),
    );
    expect(clearRes.status).toBe(200);
    expect(((await clearRes.json()) as { deleted: number }).deleted).toBe(2);
  });

  it("cascades annotation deletion when the parent artifact is deleted", async () => {
    const created = await createArtifact();
    await exports.default.fetch(
      new Request(`${BASE}/api/artifacts/${created.id}/annotations`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ kind: "comment", text: "temp", x: 1, y: 2 }),
      }),
    );
    const delArtifact = await exports.default.fetch(
      new Request(`${BASE}/api/artifacts/${created.id}`, {
        method: "DELETE",
        headers: { authorization: `Bearer ${created.writeToken}` },
      }),
    );
    expect(delArtifact.status).toBe(200);

    const after = await exports.default.fetch(
      `${BASE}/api/artifacts/${created.id}/annotations`,
    );
    expect(after.status).toBe(404);
  });
});

describe("Annotations auth enforcement (password-protected & key-gated)", () => {
  it("blocks unauthenticated GET/POST/DELETE on password-protected artifacts and allows writeToken or owner key", async () => {
    const rawOwnerKey = "oak_test_owner_key_for_annotations_123456";
    const ownerHash = await sha256Hex(rawOwnerKey);
    const app = createApp(keyAuthorizer(defaultAuthorizer));
    const appEnv = { ...env, OWNER_KEY_SHA256: ownerHash };
    const run = (req: Request) => app.fetch(req, appEnv);

    const created = await createArtifact(
      {
        title: "Encrypted Spec",
        content: "AAAA",
        encrypted: {
          salt: "AAAAAAAAAAAAAAAAAAAAAA==",
          iv: "AAAAAAAAAAAAAAAA",
          iterations: 600000,
        },
      },
      {},
      run,
    );

    // Unauthenticated GET -> 403
    expect(
      (
        await run(
          new Request(`${BASE}/api/artifacts/${created.id}/annotations`),
        )
      ).status,
    ).toBe(403);

    // Unauthenticated POST -> 403
    expect(
      (
        await run(
          new Request(`${BASE}/api/artifacts/${created.id}/annotations`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({
              kind: "comment",
              quote: "leaked?",
              text: "nope",
              x: 10,
              y: 10,
            }),
          }),
        )
      ).status,
    ).toBe(403);

    // Owner with writeToken -> 201 and 200
    const postOwner = await run(
      new Request(`${BASE}/api/artifacts/${created.id}/annotations`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${created.writeToken}`,
        },
        body: JSON.stringify({
          kind: "comment",
          quote: "secret quote",
          text: "owner note",
          x: 20,
          y: 30,
        }),
      }),
    );
    expect(postOwner.status).toBe(201);

    // Owner via X-OA-Key (bootstrap secret) -> 200 + x-oa-can-manage header
    const getOwnerKey = await run(
      new Request(`${BASE}/api/artifacts/${created.id}/annotations`, {
        headers: { "x-oa-key": rawOwnerKey },
      }),
    );
    expect(getOwnerKey.status).toBe(200);
    expect(getOwnerKey.headers.get("x-oa-can-manage")).toBe("1");
    const data = (await getOwnerKey.json()) as {
      comments: Array<{ text: string }>;
    };
    expect(data.comments[0].text).toBe("owner note");
  });

  it("hides key-gated private artifacts (404) without a valid key and allows owner key", async () => {
    const rawOwnerKey = "oak_test_private_annotations_owner_key_999";
    const ownerHash = await sha256Hex(rawOwnerKey);
    const app = createApp(keyAuthorizer(defaultAuthorizer));
    const appEnv = { ...env, OWNER_KEY_SHA256: ownerHash };
    const run = (req: Request) => app.fetch(req, appEnv);

    // Register migrated owner key via header key test too
    const created = await createArtifact({ visibility: "private" }, {}, run);

    // No key -> 404 (never leaks private artifact existence)
    expect(
      (
        await run(
          new Request(`${BASE}/api/artifacts/${created.id}/annotations`),
        )
      ).status,
    ).toBe(404);

    // Wrong key -> 404
    expect(
      (
        await run(
          new Request(`${BASE}/api/artifacts/${created.id}/annotations`, {
            headers: { "x-oa-key": await ownerHeaderKey("wrong_key_value") },
          }),
        )
      ).status,
    ).toBe(404);

    // Owner key -> 200
    expect(
      (
        await run(
          new Request(`${BASE}/api/artifacts/${created.id}/annotations`, {
            headers: { "x-oa-key": rawOwnerKey },
          }),
        )
      ).status,
    ).toBe(200);
  });
});

describe("Annotations validation and payload size limits", () => {
  it("rejects invalid kind, bad hex color, empty comment text, and bad coordinates", async () => {
    const created = await createArtifact();
    const post = (payload: unknown) =>
      exports.default.fetch(
        new Request(`${BASE}/api/artifacts/${created.id}/annotations`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(payload),
        }),
      );

    expect((await post({ kind: "laser" })).status).toBe(400);
    expect(
      (
        await post({
          kind: "stroke",
          color: "javascript:alert(1)",
          points: [{ x: 1, y: 2 }],
        })
      ).status,
    ).toBe(400);
    expect((await post({ kind: "stroke", points: [] })).status).toBe(400);
    expect(
      (await post({ kind: "comment", text: "   ", x: 10, y: 10 })).status,
    ).toBe(400);
    expect(
      (await post({ kind: "comment", text: "ok", x: 9999999, y: 10 })).status,
    ).toBe(400);
  });

  it("enforces point count, comment text size, quote size, and batch limits (413)", async () => {
    const created = await createArtifact();
    const post = (payload: unknown) =>
      exports.default.fetch(
        new Request(`${BASE}/api/artifacts/${created.id}/annotations`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(payload),
        }),
      );

    const tooManyPoints = Array.from({ length: 2001 }, (_, i) => ({
      x: i,
      y: i,
    }));
    expect((await post({ kind: "stroke", points: tooManyPoints })).status).toBe(
      413,
    );

    expect(
      (
        await post({
          kind: "comment",
          text: "a".repeat(8001),
          x: 10,
          y: 10,
        })
      ).status,
    ).toBe(413);

    expect(
      (
        await post({
          kind: "comment",
          quote: "q".repeat(2001),
          text: "ok",
          x: 10,
          y: 10,
        })
      ).status,
    ).toBe(413);

    const tooManyBatch = Array.from({ length: 51 }, () => ({
      kind: "comment",
      text: "x",
      x: 1,
      y: 1,
    }));
    expect((await post({ items: tooManyBatch })).status).toBe(413);
  });
});

describe("Viewer iframe clipboard-write permission & annotations overlay wiring", () => {
  it('adds allow="clipboard-write; fullscreen" allowfullscreen on hostShell, unlockShell, and keyShell iframes without weakening sandbox', async () => {
    const pub = await createArtifact();
    const hostHtml = await (
      await exports.default.fetch(`${BASE}/a/${pub.id}`)
    ).text();
    expect(hostHtml).toMatch(
      /<iframe id="oa-frame"[^>]*allow="clipboard-write; fullscreen" allowfullscreen[\s>]/,
    );
    expect(hostHtml).not.toMatch(/sandbox="[^"]*allow-same-origin/);
    expect(hostHtml).toContain("/annotations");
    expect(hostHtml).toContain("oa:clipboard:write");

    // Frame includes annotations overlay, undo/redo, eraser, clipboard shim, and no SVG toolbar button
    const frameHtml = await (
      await exports.default.fetch(`${BASE}/a/${pub.id}/frame`)
    ).text();
    expect(frameHtml).toContain("oa-ann-layer");
    expect(frameHtml).toContain("oa-ann-eraser");
    expect(frameHtml).toContain("oa-ann-undo");
    expect(frameHtml).toContain("oa-ann-redo");
    expect(frameHtml).not.toContain("Download annotations as SVG");
    expect(frameHtml).toContain("oa:clipboard:write");

    // Password unlockShell
    const enc = await createArtifact({
      content: "AAAA",
      encrypted: {
        salt: "AAAAAAAAAAAAAAAAAAAAAA==",
        iv: "AAAAAAAAAAAAAAAA",
        iterations: 600000,
      },
    });
    const unlockHtml = await (
      await exports.default.fetch(`${BASE}/a/${enc.id}`)
    ).text();
    expect(unlockHtml).toMatch(
      /<iframe id="oa-frame"[^>]*allow="clipboard-write; fullscreen" allowfullscreen[\s>]/,
    );
    expect(unlockHtml).not.toMatch(/sandbox="[^"]*allow-same-origin/);

    // Key-gated keyShell
    const app = createApp(keyAuthorizer(defaultAuthorizer));
    const priv = await createArtifact({ visibility: "private" }, {}, (req) =>
      app.fetch(req, env),
    );
    const keyRes = await app.fetch(new Request(`${BASE}/a/${priv.id}`), env);
    expect(keyRes.status).toBe(401);
    const keyHtml = await keyRes.text();
    expect(keyHtml).toMatch(
      /<iframe id="oa-frame"[^>]*allow="clipboard-write; fullscreen" allowfullscreen[\s>]/,
    );
    expect(keyHtml).not.toMatch(/sandbox="[^"]*allow-same-origin/);
  });

  it("includes phone-first draw bar layout, safe-area inset, stroke sizes, Done control, and touch-device hint hiding", async () => {
    const pub = await createArtifact();
    const hostHtml = await (
      await exports.default.fetch(`${BASE}/a/${pub.id}`)
    ).text();
    expect(hostHtml).toContain("viewport-fit=cover");

    const frameHtml = await (
      await exports.default.fetch(`${BASE}/a/${pub.id}/frame`)
    ).text();
    expect(frameHtml).toContain("viewport-fit=cover");
    expect(frameHtml).toContain("env(safe-area-inset-bottom");
    expect(frameHtml).toContain("@media (max-width:640px)");
    expect(frameHtml).toContain("oa-ann-done");
    expect(frameHtml).toContain("oa-ann-size");
    expect(frameHtml).toContain("overscroll-behavior:none");

    const padFrameHtml = await (
      await exports.default.fetch(`${BASE}/a/scratchpad/frame`)
    ).text();
    expect(padFrameHtml).toContain("@media (pointer: coarse)");
    expect(padFrameHtml).toContain(".oa-pad-hint");
  });
});

describe("Apple Pencil pressure strokes", () => {
  async function postStroke(id: string, body: Record<string, unknown>) {
    return exports.default.fetch(
      new Request(`${BASE}/api/artifacts/${id}/annotations`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ kind: "stroke", ...body }),
      }),
    );
  }

  it("stores per-point pressure, exports a filled outline, and leaves fixed-width strokes unchanged", async () => {
    const created = await createArtifact();
    const legacy = await postStroke(created.id, {
      color: "#ef4444",
      width: 4,
      points: [
        { x: 10, y: 10 },
        { x: 60, y: 40 },
        { x: 120, y: 20 },
      ],
    });
    expect(legacy.status).toBe(201);
    const pressure = await postStroke(created.id, {
      color: "#3b82f6",
      width: 6,
      points: [
        { x: 200, y: 300, p: 0.104 },
        { x: 240, y: 300, p: 0.9 },
        { x: 280, y: 300, p: 0 },
      ],
    });
    expect(pressure.status).toBe(201);

    const data = (await (
      await exports.default.fetch(
        `${BASE}/api/artifacts/${created.id}/annotations`,
      )
    ).json()) as {
      strokes: { points: { x: number; y: number; p?: number }[] }[];
      drawingSvg: string;
    };
    expect(data.strokes[0].points).toEqual([
      { x: 10, y: 10 },
      { x: 60, y: 40 },
      { x: 120, y: 20 },
    ]);
    expect(data.strokes[1].points).toEqual([
      { x: 200, y: 300, p: 0.1 },
      { x: 240, y: 300, p: 0.9 },
      { x: 280, y: 300, p: 0 },
    ]);
    // Fixed-width stroke: byte-for-byte the pre-pressure export.
    expect(data.drawingSvg).toContain(
      'd="M 10 10 Q 60 40 90 30 L 120 20" fill="none" stroke="#ef4444" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/>',
    );
    // Pressure stroke: closed filled outline with a thin round edge.
    expect(data.drawingSvg).toMatch(
      / Z" fill="#3b82f6" stroke="#3b82f6" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"\/>/,
    );
  });

  it("rejects pressure outside 0..1 or of the wrong type", async () => {
    const created = await createArtifact();
    for (const p of [1.5, -0.1, "0.5", null]) {
      const res = await postStroke(created.id, {
        points: [{ x: 1, y: 1, p }],
      });
      expect(res.status).toBe(400);
    }
  });

  it("builds an outline that is wider where pressure is higher", () => {
    const flat = (p: number) =>
      strokeRibbonD(
        [
          { x: 0, y: 100, p },
          { x: 50, y: 100, p },
          { x: 100, y: 100, p },
        ],
        10,
      );
    // Horizontal stroke: the outline's y extent is the filled width.
    const spread = (d: string) => {
      const ys = [...d.matchAll(/[ML] (-?[\d.]+) (-?[\d.]+)/g)].map((m) =>
        Number(m[2]),
      );
      return Math.max(...ys) - Math.min(...ys);
    };
    expect(flat(1).endsWith(" Z")).toBe(true);
    // Filled width + round edge = width * (0.3 + 1.4p).
    expect(spread(flat(1)) + 10 * RIBBON_EDGE).toBeCloseTo(17, 5);
    expect(spread(flat(0.5)) + 10 * RIBBON_EDGE).toBeCloseTo(10, 5);
    expect(spread(flat(0))).toBe(0);
    expect(strokeRibbonD([], 10)).toBe("");
    expect(strokeRibbonD([{ x: 5, y: 5, p: 0.5 }], 10)).toBe("M 1.5 5 L 8.5 5");
  });

  it("simplifies dense strokes but keeps corners, pressure changes, and both ends", () => {
    const line = Array.from({ length: 500 }, (_, i) => ({ x: i, y: 20 }));
    expect(simplifyStroke(line, 0.35, 1900)).toEqual([line[0], line[499]]);

    const corner = [
      ...Array.from({ length: 100 }, (_, i) => ({ x: i, y: 0 })),
      ...Array.from({ length: 100 }, (_, i) => ({ x: 100, y: i })),
    ];
    expect(simplifyStroke(corner, 0.35, 1900)).toEqual([
      { x: 0, y: 0 },
      { x: 100, y: 0 },
      { x: 100, y: 99 },
    ]);

    const press = line.map((pt, i) => ({ ...pt, p: i === 250 ? 1 : 0.2 }));
    expect(simplifyStroke(press, 0.35, 1900)).toContainEqual({
      x: 250,
      y: 20,
      p: 1,
    });

    const wave = Array.from({ length: 4000 }, (_, i) => ({
      x: i,
      y: Math.sin(i / 3) * 40,
    }));
    const capped = simplifyStroke(wave, 0.35, 1900);
    expect(capped.length).toBeLessThanOrEqual(1900);
    expect(capped[0]).toEqual(wave[0]);
    expect(capped[capped.length - 1]).toEqual(wave[3999]);
  });

  it("ships the Pencil wiring in the frame and a working copy of the shared geometry", async () => {
    const pub = await createArtifact();
    const frameHtml = await (
      await exports.default.fetch(`${BASE}/a/${pub.id}/frame`)
    ).text();
    for (const needle of [
      'id="oa-ann-pencil"',
      "oa-ann-pencil-only",
      "touch-action:pan-x pan-y pinch-zoom",
      // Full touch dock on any touch device (iPad), not only narrow screens.
      "@media (max-width:640px),(pointer:coarse){",
      "html.oa-ann-pen-mode:not(.oa-ann-pencil-only)",
      "#oa-ann-nib",
      "getCoalescedEvents",
      'touchType==="stylus"',
      "setPointerCapture",
      "lostpointercapture",
      "var strokeRibbonD=function strokeRibbonD(",
      "var simplifyStroke=function simplifyStroke(",
    ]) {
      expect(frameHtml, needle).toContain(needle);
    }
    // The injected functions must not lean on bundler helpers that only exist in the Worker.
    expect(frameHtml).not.toContain("__name(");
    expect(frameHtml).not.toContain("__vite");
  });
});

describe("Host relay annotation load on password-protected artifacts", () => {
  const encrypted = {
    salt: "AAAAAAAAAAAAAAAAAAAAAA==",
    iv: "AAAAAAAAAAAAAAAA",
    iterations: 600000,
  };
  const rawOwnerKey = "oak_test_relay_owner_key_123456789";

  // Runs the relay script exactly as the page serves it, answers its fetches
  // from the real Worker, and reports what a page load requested.
  async function loadPage(
    id: string,
    storage: Record<string, string> = {},
    { path = `/a/${id}`, headers = {} as Record<string, string> } = {},
  ) {
    const app = createApp(keyAuthorizer(defaultAuthorizer));
    const appEnv = { ...env, OWNER_KEY_SHA256: await sha256Hex(rawOwnerKey) };
    const html = await (
      await app.fetch(new Request(`${BASE}${path}`, { headers }), appEnv)
    ).text();
    const scripts = [
      ...html.matchAll(/<script nonce="[^"]*">([\s\S]*?)<\/script>/g),
    ]
      .map((m) => m[1])
      .filter((s) => s.includes('+"/annotations"'));
    expect(scripts).toHaveLength(1);

    const posted: Array<Record<string, unknown>> = [];
    const statuses: number[] = [];
    const pending: Promise<unknown>[] = [];
    const frameWindow = {
      postMessage: (m: Record<string, unknown>) => posted.push(m),
    };
    let onMessage: (e: unknown) => void = () => {};
    new Function(
      "window",
      "document",
      "localStorage",
      "location",
      "history",
      "fetch",
      scripts[0],
    )(
      {
        __oaCanManage: html.includes("window.__oaCanManage=true"),
        addEventListener: (_type: string, fn: typeof onMessage) => {
          onMessage = fn;
        },
      },
      {
        getElementById: (elId: string) =>
          elId === "oa-frame" ? { contentWindow: frameWindow } : null,
        addEventListener: () => {},
      },
      {
        getItem: (k: string) => storage[k] ?? null,
        setItem: (k: string, v: string) => {
          storage[k] = v;
        },
      },
      { href: `${BASE}${path}` },
      { replaceState: () => {} },
      (url: string, init: { headers: Record<string, string> }) => {
        const res = Promise.resolve(
          app.fetch(
            new Request(`${BASE}${url}`, {
              headers: { ...headers, ...init.headers },
            }),
            appEnv,
          ),
        ).then((r) => {
          statuses.push(r.status);
          return r;
        });
        pending.push(res);
        return res;
      },
    );
    onMessage({ source: frameWindow, data: { type: "oa:ann:ready" } });
    await Promise.all(pending);
    await new Promise((r) => setTimeout(r, 0));
    const init = posted.find((m) => m.type === "oa:ann:init") as
      | { comments: Array<{ text: string }> }
      | undefined;
    return { statuses, comments: init?.comments.map((c) => c.text) };
  }

  async function addComment(created: CreateResult, text: string) {
    const res = await exports.default.fetch(
      new Request(`${BASE}/api/artifacts/${created.id}/annotations`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${created.writeToken}`,
        },
        body: JSON.stringify({ kind: "comment", text, x: 1, y: 1 }),
      }),
    );
    expect(res.status).toBe(201);
  }

  async function publish(created: CreateResult, body: object) {
    const res = await exports.default.fetch(
      new Request(`${BASE}/api/artifacts/${created.id}`, {
        method: "PUT",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${created.writeToken}`,
        },
        body: JSON.stringify(body),
      }),
    );
    expect(res.status).toBe(200);
  }

  it("sends no annotations request for a signed-out visitor", async () => {
    const enc = await createArtifact({ content: "AAAA", encrypted });
    expect((await loadPage(enc.id)).statuses).toEqual([]);
  });

  it("still loads comments with a saved key, a write token, or a manage session", async () => {
    const enc = await createArtifact({ content: "AAAA", encrypted });
    await addComment(enc, "owner note");
    const loaded = { statuses: [200], comments: ["owner note"] };
    expect(await loadPage(enc.id, { "oa-key": rawOwnerKey })).toEqual(loaded);
    expect(
      await loadPage(enc.id, { [`oa-cm-wt-${enc.id}`]: enc.writeToken }),
    ).toEqual(loaded);
    expect(
      await loadPage(enc.id, {}, { path: `/a/${enc.id}?wt=${enc.writeToken}` }),
    ).toEqual(loaded);
    expect(
      await loadPage(enc.id, {}, { headers: { "x-oa-key": rawOwnerKey } }),
    ).toEqual(loaded);
  });

  it("still loads comments for a signed-out visitor on a public artifact", async () => {
    const pub = await createArtifact();
    await addComment(pub, "public note");
    expect(await loadPage(pub.id)).toEqual({
      statuses: [200],
      comments: ["public note"],
    });
  });

  // The API gates on the current version, whichever version is on screen.
  it("follows the current version when versions mix plain and encrypted", async () => {
    const nowLocked = await createArtifact();
    await publish(nowLocked, { content: "AAAA", encrypted });
    expect(
      (await loadPage(nowLocked.id, {}, { path: `/a/${nowLocked.id}?v=1` }))
        .statuses,
    ).toEqual([]);

    const nowOpen = await createArtifact({ content: "AAAA", encrypted });
    await publish(nowOpen, { content: "<p>open</p>", encrypted: null });
    await addComment(nowOpen, "open note");
    expect(
      await loadPage(nowOpen.id, {}, { path: `/a/${nowOpen.id}?v=1` }),
    ).toEqual({ statuses: [200], comments: ["open note"] });
  });
});
