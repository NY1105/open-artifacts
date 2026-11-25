import { execFileSync } from "node:child_process";
import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";

const ROOT = resolve(__dirname, "../..");
const INSTALL = join(ROOT, "scripts/install-skill.mjs");
const SKILL = "using-open-artifacts";

// Files that ship to users or decide where requests go. Code comments and
// tests may still name the upstream project; these may not.
function shippedFiles(): string[] {
  const tracked = execFileSync("git", ["ls-files"], { cwd: ROOT })
    .toString()
    .split("\n")
    .filter(Boolean);
  return tracked.filter(
    (file) =>
      file.startsWith(`skills/${SKILL}/`) ||
      file.startsWith("public/") ||
      file.startsWith(".artifacts") ||
      /^README.*\.md$/.test(file),
  );
}

describe("detached from upstream", () => {
  it("no shipped file names the upstream host or repository", () => {
    const hits = shippedFiles()
      .filter((file) => !file.startsWith("public/vendor/"))
      .filter((file) => existsSync(join(ROOT, file)))
      .filter((file) =>
        /coda0/i.test(readFileSync(join(ROOT, file), "latin1")),
      );
    expect(hits).toEqual([]);
  });

  it("the repo has no project config that points the CLI elsewhere", () => {
    expect(existsSync(join(ROOT, ".artifacts/config.json"))).toBe(false);
  });

  it("keeps the owner's SKILL.md description (19 Oct edit)", () => {
    const skill = readFileSync(join(ROOT, `skills/${SKILL}/SKILL.md`), "utf8");
    expect(skill).toMatch(
      /^description: "Use this skill when the user has finished something/m,
    );
  });
});

describe("scripts/install-skill.mjs", () => {
  function fakeHome() {
    const home = mkdtempSync(join(tmpdir(), "oa-install-home-"));
    const target = join(home, ".agents/skills", SKILL);
    mkdirSync(target, { recursive: true });
    writeFileSync(join(target, "SKILL.md"), "old upstream copy\n");
    writeFileSync(
      join(home, ".agents/.skill-lock.json"),
      JSON.stringify({
        version: 3,
        skills: {
          [SKILL]: { source: "coda0HQ/open-artifacts" },
          other: { source: "someone/else" },
        },
      }),
    );
    return { home, target };
  }

  function install(home: string, ...args: string[]) {
    return execFileSync(process.execPath, [INSTALL, ...args], {
      env: { ...process.env, HOME: home },
    }).toString();
  }

  it("copies the repo skill, keeps a backup, and drops the upstream lock entry", () => {
    const { home, target } = fakeHome();
    install(home);

    expect(readFileSync(join(target, "SKILL.md"), "utf8")).toBe(
      readFileSync(join(ROOT, `skills/${SKILL}/SKILL.md`), "utf8"),
    );
    expect(existsSync(join(target, "scripts/artifact.mjs"))).toBe(true);

    const backups = execFileSync("ls", [join(home, ".agents/skills")])
      .toString()
      .split("\n")
      .filter((name) => name.startsWith(`${SKILL}.bak-`));
    expect(backups).toHaveLength(1);
    expect(
      readFileSync(
        join(home, ".agents/skills", backups[0], "SKILL.md"),
        "utf8",
      ),
    ).toBe("old upstream copy\n");

    const lock = JSON.parse(
      readFileSync(join(home, ".agents/.skill-lock.json"), "utf8"),
    );
    expect(lock.skills[SKILL]).toBeUndefined();
    expect(lock.skills.other).toEqual({ source: "someone/else" });

    const link = join(home, ".claude/skills", SKILL);
    expect(lstatSync(link).isSymbolicLink()).toBe(true);
    expect(readlinkSync(link)).toBe(`../../.agents/skills/${SKILL}`);
  });

  it("--dry-run changes nothing", () => {
    const { home, target } = fakeHome();
    const out = install(home, "--dry-run");
    expect(out).toContain("dry run");
    expect(readFileSync(join(target, "SKILL.md"), "utf8")).toBe(
      "old upstream copy\n",
    );
    expect(existsSync(join(home, ".claude/skills", SKILL))).toBe(false);
  });
});
