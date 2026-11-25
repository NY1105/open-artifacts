import { exports } from "cloudflare:workers";
import { describe, expect, it } from "vitest";

// tests/features/links.feature. The click behaviour itself is measured in a
// real browser (headless Chrome against `wrangler dev`); these tests pin the
// served pieces it depends on.

const BASE = "http://artifacts.test";

async function create(extra: Record<string, unknown> = {}): Promise<string> {
  const response = await exports.default.fetch(
    new Request(`${BASE}/api/artifacts`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        content: '<p><a href="https://example.com/">out</a></p>',
        title: "Links",
        favicon: "🔗",
        ...extra,
      }),
    }),
  );
  return ((await response.json()) as { id: string }).id;
}

const encrypted = {
  content: "AAAA",
  encrypted: {
    salt: "AAAAAAAAAAAAAAAAAAAAAA==",
    iv: "AAAAAAAAAAAAAAAA",
    iterations: 600000,
  },
};

describe("links inside an artifact", () => {
  it("the frame carries the link script that hands off-page clicks to the host", async () => {
    const id = await create();
    const html = await (
      await exports.default.fetch(`${BASE}/a/${id}/frame`)
    ).text();
    expect(html).toContain('type:"oa:open"');
    // #anchors stay in the frame's own document (srcdoc frames included).
    expect(html).toContain("location.hash=raw.slice(1)");
  });

  it("the host opens own artifact links in the same tab and others in a new tab", async () => {
    const id = await create();
    const html = await (await exports.default.fetch(`${BASE}/a/${id}`)).text();
    expect(html).toContain('msg.type==="oa:open"');
    expect(html).toContain("location.assign(");
    expect(html).toContain(
      'window.open(u.href,"_blank","noopener,noreferrer")',
    );
  });

  it("new tabs from the frame escape the sandbox (header and iframe attribute)", async () => {
    const id = await create();
    const frame = await exports.default.fetch(`${BASE}/a/${id}/frame`);
    expect(frame.headers.get("content-security-policy")).toContain(
      "allow-popups allow-popups-to-escape-sandbox",
    );
    const host = await (await exports.default.fetch(`${BASE}/a/${id}`)).text();
    expect(host).toContain(
      'sandbox="allow-scripts allow-modals allow-forms allow-popups allow-popups-to-escape-sandbox"',
    );
    // Never top-navigation or same-origin: only the host moves the tab.
    expect(host).not.toMatch(/sandbox="[^"]*allow-top-navigation/);
    expect(host).not.toMatch(/sandbox="[^"]*allow-same-origin/);
  });

  it("the password page's frame can open new tabs and carries the link script", async () => {
    const id = await create(encrypted);
    const html = await (await exports.default.fetch(`${BASE}/a/${id}`)).text();
    expect(html).toContain(
      'sandbox="allow-scripts allow-modals allow-popups allow-popups-to-escape-sandbox"',
    );
    expect(html).toContain('type:\\"oa:open\\"');
    expect(html).toContain('msg.type==="oa:open"');
  });

  it("the key page (PR 3 + PR 4 together) routes oa:open links, guarded by the frame window", async () => {
    const id = await create({ visibility: "org", orgId: "team" });
    const response = await exports.default.fetch(`${BASE}/a/${id}`);
    expect(response.status).toBe(401);
    const html = await response.text();
    // The spliced frame template carries the frame-side link script...
    expect(html).toContain('type:\\"oa:open\\"');
    // ...and the key page listens for it, only from its own frame.
    const listener = html.slice(html.indexOf("function oaOpenFromFrame"));
    expect(listener).toContain("if(e.source!==frame.contentWindow)return;");
    expect(listener).toContain('msg.type==="oa:open"');
    expect(html).toContain(
      'window.open(u.href,"_blank","noopener,noreferrer")',
    );
  });

  it("a trailing slash redirects to the artifact URL and keeps the query", async () => {
    const id = await create();
    const response = await exports.default.fetch(`${BASE}/a/${id}/?v=1`, {
      redirect: "manual",
    });
    expect(response.status).toBe(301);
    expect(response.headers.get("location")).toBe(`/a/${id}?v=1`);
  });
});
