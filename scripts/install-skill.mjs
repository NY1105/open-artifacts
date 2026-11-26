#!/usr/bin/env node
// Install the using-open-artifacts skill from THIS repo (not from upstream).
//
//   node scripts/install-skill.mjs            install
//   node scripts/install-skill.mjs --dry-run  show what would change
//
// 1. Copies skills/using-open-artifacts to ~/.agents/skills/using-open-artifacts.
//    An existing copy is renamed to using-open-artifacts.bak-<timestamp> first.
// 2. Removes the skill's entry from ~/.agents/.skill-lock.json, so
//    `npx skills update` no longer pulls the upstream repo over it.
// 3. Links ~/.claude/skills/using-open-artifacts to the copy when missing.
import {
  cpSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const SKILL = "using-open-artifacts";
const dryRun = process.argv.includes("--dry-run");
const home = homedir();
const source = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "skills",
  SKILL,
);
const skillsDir = join(home, ".agents", "skills");
const target = join(skillsDir, SKILL);
const lockPath = join(home, ".agents", ".skill-lock.json");
const claudeLink = join(home, ".claude", "skills", SKILL);

const steps = [];
const say = (line) => console.log(`${dryRun ? "[dry run] " : ""}${line}`);

if (existsSync(target)) {
  const backup = `${target}.bak-${new Date().toISOString().replace(/[:.]/g, "-")}`;
  steps.push([
    `back up ${target} -> ${backup}`,
    () => renameSync(target, backup),
  ]);
}
steps.push([
  `copy ${source} -> ${target}`,
  () => {
    mkdirSync(skillsDir, { recursive: true });
    cpSync(source, target, { recursive: true });
  },
]);

if (existsSync(lockPath)) {
  const lock = JSON.parse(readFileSync(lockPath, "utf8"));
  if (lock.skills?.[SKILL]) {
    steps.push([
      `remove "${SKILL}" (source ${lock.skills[SKILL].source ?? "?"}) from ${lockPath}`,
      () => {
        delete lock.skills[SKILL];
        writeFileSync(lockPath, `${JSON.stringify(lock, null, 2)}\n`);
      },
    ]);
  }
}

if (!existsSync(claudeLink)) {
  steps.push([
    `link ${claudeLink} -> ../../.agents/skills/${SKILL}`,
    () => {
      mkdirSync(dirname(claudeLink), { recursive: true });
      symlinkSync(`../../.agents/skills/${SKILL}`, claudeLink);
    },
  ]);
}

for (const [label, run] of steps) {
  say(label);
  if (!dryRun) run();
}
say(dryRun ? "nothing changed" : "done");
