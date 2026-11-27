import { Script } from "node:vm";
import { describe, expect, it } from "vitest";

// The key shell and the key chip are inline scripts built from template
// strings; a lost escape there is a syntax error that only a parser sees.
// Workers forbid eval, so this parses them under Node. The path is a variable
// so the CLI typecheck does not follow into Worker code.
const WRAP = "../../src/wrap.ts";
type Wrap = Record<string, (options: Record<string, unknown>) => string>;

function parseInline(html: string): number {
  const scripts = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/g)]
    .filter((m) => !/\bsrc=|application\/json/.test(m[1]))
    .map((m) => m[2]);
  for (const code of scripts) new Script(code);
  return scripts.length;
}

const brand = {
  name: "Open Artifacts",
  wordmark: "OPEN ARTIFACTS",
  tagline: "t",
};

describe("access-key scripts parse", () => {
  it("key shell (html and markdown)", async () => {
    const wrap = (await import(WRAP)) as Wrap;
    for (const format of ["html", "markdown"]) {
      const html = wrap.keyShell({
        brand,
        branded: false,
        brandUrl: null,
        artifactId: "AAAAAAAAAAAA",
        format,
        version: null,
        nonce: "bm9uY2U=",
      });
      expect(parseInline(html)).toBeGreaterThan(3);
      expect(html).not.toContain("Forget key");
    }
  });

  it("host shell with the key chip", async () => {
    const wrap = (await import(WRAP)) as Wrap;
    const html = wrap.hostShell({
      title: "T",
      description: "",
      favicon: "📊",
      url: "http://x.test/a/A",
      ogImage: "http://x.test/og/A",
      brand,
      branded: false,
      brandUrl: null,
      artifactId: "AAAAAAAAAAAA",
      comments: [],
      frameSrc: "/a/A/frame",
      nonce: "bm9uY2U=",
      versions: [],
      currentVersion: 1,
      canManage: false,
      visibility: "public",
      liveEnabled: false,
      liveWsUrl: "ws://x.test",
      handoffEnabled: false,
      handoffs: [],
    });
    expect(parseInline(html)).toBeGreaterThan(3);
  });
  it("directory page", async () => {
    const wrap = (await import(WRAP)) as Wrap;
    const html = wrap.directoryPage({
      brand,
      branded: false,
      brandUrl: null,
      nonce: "bm9uY2U=",
    });
    expect(parseInline(html)).toBeGreaterThan(3);
    expect(html).toContain('id="oa-key-form"');
  });
});
