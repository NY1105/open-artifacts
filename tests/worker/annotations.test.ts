import { env, exports } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { createApp } from "../../src/app";
import { defaultAuthorizer } from "../../src/authorizer";
import { keyAuthorizer, ownerHeaderKey } from "../../src/keys";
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
