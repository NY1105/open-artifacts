import { execFile } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const SCRIPT = resolve(
  __dirname,
  "../../skills/using-open-artifacts/scripts/artifact.mjs",
);
const run = promisify(execFile);

const DUMMY_TOKEN = "wt_ann_secret_token_1122334455667788";
const DUMMY_OWNER_KEY = "oak_ann_owner_key_99887766554433221100";
const DUMMY_LINK_PW = "super-secret-link-password-42";

const SAMPLE_SVG =
  '<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="2200" viewBox="0 0 1200 2200"><path data-stroke-id="st1" d="M 100 200 L 300 400" fill="none" stroke="#ef4444" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/></svg>';

const SAMPLE_PAYLOAD = {
  artifactId: "annDoc123456",
  title: "Architecture Review",
  version: 2,
  updatedAt: "2026-12-04T05:30:00.000Z",
  comments: [
    {
      id: "cm1",
      artifactId: "annDoc123456",
      kind: "comment",
      version: 2,
      quote: "p99 latency must stay under 120ms",
      text: "Verify with cold-start Worker numbers too",
      author: "Nicholas",
      section: "Performance Budget",
      x: 412,
      y: 780,
      docWidth: 1200,
      docHeight: 2200,
      createdAt: "2026-12-04T05:25:00.000Z",
      updatedAt: "2026-12-04T05:25:00.000Z",
    },
    {
      id: "cm2",
      artifactId: "annDoc123456",
      kind: "comment",
      version: 2,
      quote: "",
      text: "Pin directly on the diagram box",
      author: null,
      section: "System Diagram",
      x: 640,
      y: 1320,
      docWidth: 1200,
      docHeight: 2200,
      createdAt: "2026-12-04T05:28:00.000Z",
      updatedAt: "2026-12-04T05:28:00.000Z",
    },
  ],
  strokes: [
    {
      id: "st1",
      artifactId: "annDoc123456",
      kind: "stroke",
      version: 2,
      color: "#ef4444",
      width: 3,
      points: [
        { x: 100, y: 200 },
        { x: 200, y: 300 },
        { x: 300, y: 400 },
      ],
      bbox: { x: 100, y: 200, width: 200, height: 200 },
      section: "Performance Budget",
      docWidth: 1200,
      docHeight: 2200,
      createdAt: "2026-12-04T05:20:00.000Z",
      updatedAt: "2026-12-04T05:20:00.000Z",
    },
  ],
  drawingSvg: SAMPLE_SVG,
};

let server: Server;
let baseUrl = "";
let workDir = "";
let lastRequestPath = "";
let lastAuthHeader = "";
let lastKeyHeader = "";

beforeAll(async () => {
  workDir = mkdtempSync(join(tmpdir(), "oa-cli-ann-"));
  server = createServer((req, res) => {
    lastRequestPath = req.url ?? "";
    lastAuthHeader = String(req.headers.authorization ?? "");
    lastKeyHeader = String(req.headers["x-oa-key"] ?? "");

    if (req.url?.startsWith("/api/artifacts/annDoc123456/annotations")) {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(SAMPLE_PAYLOAD));
      return;
    }
    if (req.url?.startsWith("/api/artifacts/emptyDoc1234/annotations")) {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          artifactId: "emptyDoc1234",
          title: "Blank",
          version: 1,
          updatedAt: "2026-12-04T05:00:00.000Z",
          comments: [],
          strokes: [],
          drawingSvg: "",
        }),
      );
      return;
    }
    if (req.url?.startsWith("/api/artifacts/leakErr12345/annotations")) {
      res.writeHead(403, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          error: `denied auth=${lastAuthHeader} key=${lastKeyHeader} raw=${DUMMY_OWNER_KEY}`,
        }),
      );
      return;
    }
    res.writeHead(404, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: "artifact not found" }));
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  const addr = server.address();
  if (addr && typeof addr !== "string") {
    baseUrl = `http://127.0.0.1:${addr.port}`;
  }
});

afterAll(async () => {
  await new Promise<void>((done) => server.close(() => done()));
  rmSync(workDir, { recursive: true, force: true });
});

function cliEnv(extra: Record<string, string> = {}) {
  return {
    ...process.env,
    HOME: workDir,
    OPEN_ARTIFACTS_URL: baseUrl,
    ...extra,
  };
}

describe("CLI: artifact.mjs annotations <id-or-url>", () => {
  it("prints readable comments (with quotes & sections) and drawing stroke summaries", async () => {
    const { stdout } = await run(
      "node",
      [SCRIPT, "annotations", "annDoc123456", "--api", baseUrl],
      { cwd: workDir, env: cliEnv() },
    );
    expect(stdout).toContain(
      "Annotations for annDoc123456 (v2) — Architecture Review",
    );
    expect(stdout).toContain("Comments (2):");
    expect(stdout).toContain(
      '1. [Performance Budget] "p99 latency must stay under 120ms"',
    );
    expect(stdout).toContain(
      "Comment: Verify with cold-start Worker numbers too",
    );
    expect(stdout).toContain("2. [System Diagram] (pinned note)");
    expect(stdout).toContain("Drawings (1 stroke):");
    expect(stdout).toContain(
      "1. [Performance Budget] color=#ef4444 width=3 points=3 bbox=(100, 200, 200x200)",
    );
  });

  it("accepts a full artifact URL (with ?v=) and extracts origin, id, and version", async () => {
    const { stdout } = await run(
      "node",
      [SCRIPT, "annotations", `${baseUrl}/a/annDoc123456?v=2`],
      { cwd: workDir, env: cliEnv({ OPEN_ARTIFACTS_URL: "" }) },
    );
    expect(lastRequestPath).toBe("/api/artifacts/annDoc123456/annotations?v=2");
    expect(stdout).toContain("Comments (2):");
  });

  it("emits pure machine-readable JSON with --json and writes SVG with --svg", async () => {
    const svgOut = join(workDir, "out/drawings.svg");
    const { stdout, stderr } = await run(
      "node",
      [
        SCRIPT,
        "annotations",
        "annDoc123456",
        "--api",
        baseUrl,
        "--json",
        "--svg",
        svgOut,
      ],
      { cwd: workDir, env: cliEnv() },
    );
    const parsed = JSON.parse(stdout) as typeof SAMPLE_PAYLOAD;
    expect(parsed.artifactId).toBe("annDoc123456");
    expect(parsed.comments).toHaveLength(2);
    expect(parsed.strokes).toHaveLength(1);
    expect(parsed.drawingSvg).toContain("<svg ");
    expect(stderr).toContain("saved SVG:");
    expect(readFileSync(svgOut, "utf8")).toBe(SAMPLE_SVG);
  });

  it("handles empty annotations cleanly", async () => {
    const { stdout } = await run(
      "node",
      [SCRIPT, "annotations", "emptyDoc1234", "--api", baseUrl],
      { cwd: workDir, env: cliEnv() },
    );
    expect(stdout).toContain("No annotations yet.");
  });

  it("never leaks bearer tokens, owner keys, or link passwords in output or errors", async () => {
    let errStdout = "";
    let errStderr = "";
    try {
      await run(
        "node",
        [
          SCRIPT,
          "annotations",
          `${baseUrl}/a/leakErr12345#pw=${encodeURIComponent(DUMMY_LINK_PW)}`,
          "--api",
          baseUrl,
          "--token",
          DUMMY_TOKEN,
        ],
        {
          cwd: workDir,
          env: cliEnv({ OPEN_ARTIFACTS_OWNER_KEY: DUMMY_OWNER_KEY }),
        },
      );
      expect.unreachable("expected CLI to exit non-zero on 403");
    } catch (err) {
      const e = err as { stdout?: string; stderr?: string };
      errStdout = e.stdout ?? "";
      errStderr = e.stderr ?? "";
    }
    const combined = `${errStdout}\n${errStderr}`;
    expect(combined).not.toContain(DUMMY_TOKEN);
    expect(combined).not.toContain(DUMMY_OWNER_KEY);
    expect(combined).not.toContain(DUMMY_LINK_PW);
    expect(combined).not.toContain("oah_");
    expect(combined).toContain("[REDACTED]");
  });
});
