import { exports } from "cloudflare:workers";
import { describe, expect, it } from "vitest";

const BASE = "http://artifacts.test";
const NOINDEX = "noindex, nofollow";

const get = (path: string, init?: RequestInit) =>
  exports.default.fetch(new Request(`${BASE}${path}`, init));

describe("instance is not indexable by search engines", () => {
  it("stamps X-Robots-Tag on every response, including errors and assets", async () => {
    const created = await get("/api/artifacts", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        title: "Noindex",
        favicon: "🔬",
        content: "<p>hi</p>",
      }),
    });
    expect(created.status).toBe(201);
    expect(created.headers.get("x-robots-tag")).toBe(NOINDEX);
    const { id } = (await created.json()) as { id: string };

    for (const path of [
      "/",
      "/a/",
      "/docs",
      "/install.md",
      "/robots.txt",
      "/health",
      `/a/${id}`,
      `/a/${id}/frame`,
      `/og/${id}`,
      `/api/artifacts/${id}`,
      `/api/artifacts/${id}/raw`,
      "/a/doesnotexist",
      "/api/artifacts/doesnotexist/raw",
    ]) {
      const res = await get(path);
      await res.arrayBuffer();
      expect(res.headers.get("x-robots-tag"), path).toBe(NOINDEX);
    }
  });

  it("does not add a robots.txt Disallow (crawlers must see the noindex)", async () => {
    const res = await get("/robots.txt");
    const body = await res.text();
    expect(body).not.toMatch(/disallow/i);
  });

  it("puts a robots meta tag in the viewer shell", async () => {
    const created = await get("/api/artifacts", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        title: "Noindex",
        favicon: "🔬",
        content: "<p>hi</p>",
      }),
    });
    const { id } = (await created.json()) as { id: string };
    const html = await (await get(`/a/${id}`)).text();
    expect(html).toContain(`<meta name="robots" content="${NOINDEX}">`);
  });
});
