import { exports } from "cloudflare:workers";
import { describe, expect, it } from "vitest";

const BASE = "http://artifacts.test";

async function create(
  overrides: Record<string, unknown> = {},
): Promise<{ id: string }> {
  const res = await exports.default.fetch(
    new Request(`${BASE}/api/artifacts`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        content: "<p>body</p>",
        title: "Host UI",
        favicon: "📊",
        ...overrides,
      }),
    }),
  );
  expect(res.status).toBe(201);
  return (await res.json()) as { id: string };
}

describe("host page UI after removing legacy upstream comments", () => {
  it("omits all legacy comment UI from the host page and artifact frame", async () => {
    const { id } = await create();
    const hostHtml = await (
      await exports.default.fetch(`${BASE}/a/${id}`)
    ).text();
    const frameHtml = await (
      await exports.default.fetch(`${BASE}/a/${id}/frame`)
    ).text();

    for (const legacy of [
      "oa-cm-drawer",
      "oa-cm-toggle",
      "oa-cm-tool",
      "oa-cm-compose",
      "Your name (optional)",
      'placeholder="Add a comment"',
      'id="oa-cm-data"',
    ]) {
      expect(hostHtml).not.toContain(legacy);
    }

    for (const legacyFrame of [
      "oa-cm-sel",
      "oa-cm-pin",
      "Comment on selection",
      "::highlight(oa-cm)",
    ]) {
      expect(frameHtml).not.toContain(legacyFrame);
    }
  });

  it("omits all legacy comment UI from the encrypted unlock shell", async () => {
    const { id } = await create({
      content: "AAAA",
      encrypted: {
        salt: "AAAAAAAAAAAAAAAAAAAAAA==",
        iv: "AAAAAAAAAAAAAAAA",
        iterations: 600000,
      },
    });
    const html = await (await exports.default.fetch(`${BASE}/a/${id}`)).text();
    expect(html).not.toContain("oa-cm-drawer");
    expect(html).not.toContain("oa-cm-toggle");
    expect(html).not.toContain("oa-cm-compose");
    expect(html).not.toContain("Your name (optional)");
    expect(html).toContain("/annotations");
    expect(html).toContain("oa-shortcut-sheet");
  });

  it("preserves ?wt= owner token capture and URL stripping for annotations", async () => {
    const { id } = await create();
    const html = await (await exports.default.fetch(`${BASE}/a/${id}`)).text();
    expect(html).toContain('u.searchParams.get("wt")');
    expect(html).toContain('u.searchParams.delete("wt")');
    expect(html).toContain("history.replaceState");
    expect(html).toContain('store.set("oa-cm-wt-"+ID,wt)');
  });

  it("exposes global host shortcuts and updated shortcut sheet without legacy C shortcut", async () => {
    const { id } = await create();
    const html = await (await exports.default.fetch(`${BASE}/a/${id}`)).text();
    expect(html).toContain("oa-shortcut-sheet");
    expect(html).toContain("Right-drag");
    expect(html).toContain("2x Right-click");
    expect(html).toContain('e.key==="t"||e.key==="T"');
    expect(html).not.toContain("Toggle comments");
  });
});
