import { exports } from "cloudflare:workers";
import { describe, expect, it } from "vitest";

// tests/features/doc-number.feature
const BASE = "http://artifacts.test";

async function publish(title: string) {
  const res = await exports.default.fetch(`${BASE}/api/artifacts`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ content: "<p>x</p>", title, favicon: "📄" }),
  });
  return (await res.json()) as { id: string; writeToken: string };
}

async function numberOf(id: string) {
  const res = await exports.default.fetch(`${BASE}/api/artifacts/${id}`);
  return ((await res.json()) as { number: number }).number;
}

describe("doc numbers", () => {
  it("gives a new page the next number and never reuses a deleted one", async () => {
    const first = await publish("Number one");
    const second = await publish("Number two");
    const n = await numberOf(first.id);
    expect(n).toBeGreaterThan(0);
    expect(await numberOf(second.id)).toBe(n + 1);

    const deleted = await exports.default.fetch(
      `${BASE}/api/artifacts/${second.id}`,
      {
        method: "DELETE",
        headers: { authorization: `Bearer ${second.writeToken}` },
      },
    );
    expect(deleted.ok).toBe(true);
    const third = await publish("Number three");
    expect(await numberOf(third.id)).toBe(n + 2);
  });

  it("shows #N before the title in the navbar", async () => {
    const page = await publish("Navbar number");
    const n = await numberOf(page.id);
    const html = await (
      await exports.default.fetch(`${BASE}/a/${page.id}`)
    ).text();
    expect(html).toContain(
      `<span class="oa-header-num">#${n} · </span><span class="oa-header-title-text">Navbar number</span>`,
    );
  });

  it("the directory shows, sorts and searches by number", async () => {
    const html = await (await exports.default.fetch(`${BASE}/a/`)).text();
    expect(html).toContain('id="oa-dir-sort"');
    expect(html).toContain('"oa-dir-num"');
    expect(html).toContain("Search #, title or description");
  });
});
