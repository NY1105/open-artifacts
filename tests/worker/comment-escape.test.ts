import { exports } from "cloudflare:workers";
import { describe, expect, it } from "vitest";

// Access keys live in the host page's localStorage, so a script injected into
// the host chrome could read them. Comment text is the main untrusted input
// the host renders; it must reach the page only as inert data.
const BASE = "http://artifacts.test";
const PAYLOAD = `<img src=x onerror="window.__pwned=1"></script><script>window.__pwned=2</script>`;

async function hostWithComment(extra: Record<string, unknown> = {}) {
  const created = await exports.default.fetch(
    new Request(`${BASE}/api/artifacts`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        content: "<p>hi</p>",
        title: "Escape",
        favicon: "📊",
        ...extra,
      }),
    }),
  );
  const { id } = (await created.json()) as { id: string };
  const posted = await exports.default.fetch(
    new Request(`${BASE}/api/artifacts/${id}/comments`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ author: PAYLOAD, body: PAYLOAD }),
    }),
  );
  expect(posted.status).toBe(201);
  return (await exports.default.fetch(`${BASE}/a/${id}`)).text();
}

describe("comment text is escaped in the host chrome", () => {
  for (const [name, extra] of [
    ["plain page", {}],
    [
      "password page",
      {
        content: "AAAA",
        encrypted: {
          salt: "AAAAAAAAAAAAAAAAAAAAAA==",
          iv: "AAAAAAAAAAAAAAAA",
          iterations: 600000,
        },
      },
    ],
  ] as const) {
    it(`${name}: no raw markup from a legacy comment reaches the HTML`, async () => {
      const html = await hostWithComment(extra);
      expect(html).not.toContain("<img src=x");
      expect(html).not.toContain("<script>window.__pwned");
      expect(html).not.toContain("</script><script>");
      // Legacy comments are no longer rendered into host HTML at all.
      expect(html).not.toContain("window.__pwned=1");
    });
  }
});
