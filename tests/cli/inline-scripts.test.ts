import { Script } from "node:vm";
import { describe, expect, it } from "vitest";

// Every viewer page is mostly inline <script> built from template strings, and
// a lost backslash there (e.g. a regex) is a syntax error that silently kills
// the whole script in the browser while string-matching tests stay green.
// Workers forbid eval, so this sweep parses the served scripts under Node.
// The path is a variable so the CLI typecheck does not follow into Worker code.
const WRAP = "../../src/wrap.ts";

type Wrap = Record<string, (options: Record<string, unknown>) => string>;

function inlineScripts(html: string): string[] {
  return [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/g)]
    .filter(
      (m) => !/\bsrc=/.test(m[1]) && !/type="application\/json"/.test(m[1]),
    )
    .map((m) => m[2]);
}

function parseAll(name: string, html: string) {
  const scripts = inlineScripts(html);
  expect(scripts.length, `${name} has inline scripts`).toBeGreaterThan(0);
  for (const [i, code] of scripts.entries()) {
    try {
      new Script(code, { filename: `${name}#${i}` });
    } catch (error) {
      throw new Error(
        `${name} script #${i} does not parse: ${String(error)}\n${code.slice(0, 300)}`,
      );
    }
  }
}

const brand = {
  name: "Open Artifacts",
  wordmark: "OPEN ARTIFACTS",
  tagline: "t",
};
const common = {
  title: "T",
  description: "D",
  favicon: "📊",
  url: "http://x.test/a/AAAAAAAAAAAA",
  ogImage: "http://x.test/og/AAAAAAAAAAAA",
  brand,
  branded: false,
  brandUrl: null,
  artifactId: "AAAAAAAAAAAA",
  comments: [],
  nonce: "bm9uY2U=",
  versions: [
    {
      version: 1,
      label: null,
      title: "T",
      description: "",
      favicon: "📊",
      format: "html",
      encrypted: false,
      size: 1,
      createdAt: "2026-01-01T00:00:00Z",
    },
  ],
  currentVersion: 1,
  canManage: true,
  visibility: "public",
};

describe("every inline script on viewer pages parses", () => {
  it("host shell (all optional surfaces on)", async () => {
    const wrap = (await import(WRAP)) as Wrap;
    parseAll(
      "hostShell",
      wrap.hostShell({
        ...common,
        frameSrc: "/a/AAAAAAAAAAAA/frame",
        liveEnabled: true,
        liveWsUrl: "ws://x.test/api/artifacts/AAAAAAAAAAAA/live",
        handoffEnabled: true,
        handoffs: [],
      }),
    );
  });

  it("unlock shell (password page)", async () => {
    const wrap = (await import(WRAP)) as Wrap;
    parseAll(
      "unlockShell",
      wrap.unlockShell({
        ...common,
        format: "html",
        envelope: {
          salt: "AA==",
          iv: "AA==",
          iterations: 1,
          ciphertext: "AA==",
        },
      }),
    );
  });

  it("frame document (html and markdown)", async () => {
    const wrap = (await import(WRAP)) as Wrap;
    for (const format of ["html", "markdown"]) {
      parseAll(
        `frameDocument:${format}`,
        wrap.frameDocument({
          format,
          content: "<p>x</p>",
          nonce: "bm9uY2U=",
          handoffEnabled: true,
        }),
      );
    }
  });
});
