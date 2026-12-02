import { env, exports } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { ensureSchemaForTests, resetSchemaMemoForTests } from "../../src/store";

const BASE = "http://artifacts.test";

async function dropAllTables(): Promise<void> {
  // Order: dependents first. IF EXISTS so a blank isolate is fine.
  for (const table of ["comments", "versions", "artifacts", "doc_numbers"]) {
    await env.DB.prepare(`DROP TABLE IF EXISTS ${table}`).run();
  }
  await env.DB.prepare("DROP INDEX IF EXISTS idx_artifacts_channel_hash").run();
  await env.DB.prepare(
    "DROP INDEX IF EXISTS idx_comments_artifact_created",
  ).run();
  await forgetSchemaVersion();
}

// Forget the applied-schema marker too, so the next ensureSchema runs the
// full migration list instead of taking the up-to-date fast path.
async function forgetSchemaVersion(): Promise<void> {
  await env.DB.prepare("DROP TABLE IF EXISTS schema_meta").run();
  resetSchemaMemoForTests(env.DB);
}

async function columnNames(table: string): Promise<string[]> {
  const rows = await env.DB.prepare(`PRAGMA table_info(${table})`).all<{
    name: string;
  }>();
  return (rows.results ?? []).map((row) => row.name);
}

// Seed the pre-migration schema directly: artifacts without channel_hash,
// versions without per-version metadata columns. ensureSchema must then add
// the missing columns and backfill them from the parent artifact.
async function seedLegacyVersionsDatabase(id: string): Promise<void> {
  await dropAllTables();
  const now = new Date().toISOString();
  await env.DB.prepare(
    `CREATE TABLE artifacts (
      id TEXT PRIMARY KEY,
      token_hash TEXT NOT NULL,
      title TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      favicon TEXT NOT NULL,
      format TEXT NOT NULL,
      encrypted INTEGER NOT NULL DEFAULT 0,
      current_version INTEGER NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )`,
  ).run();
  await env.DB.prepare(
    `CREATE TABLE versions (
      artifact_id TEXT NOT NULL,
      version INTEGER NOT NULL,
      label TEXT,
      size INTEGER NOT NULL,
      created_at TEXT NOT NULL,
      PRIMARY KEY (artifact_id, version)
    )`,
  ).run();
  await env.DB.prepare(
    `INSERT INTO artifacts (id, token_hash, title, description, favicon, format, encrypted, current_version, created_at, updated_at)
     VALUES (?, 'hash', 'Legacy Title', 'Legacy description', '📜', 'html', 0, 2, ?, ?)`,
  )
    .bind(id, now, now)
    .run();
  await env.DB.batch([
    env.DB.prepare(
      `INSERT INTO versions (artifact_id, version, label, size, created_at) VALUES (?, 1, NULL, 10, ?)`,
    ).bind(id, now),
    env.DB.prepare(
      `INSERT INTO versions (artifact_id, version, label, size, created_at) VALUES (?, 2, 'v2', 12, ?)`,
    ).bind(id, now),
  ]);
}

// v1 comments shape — the three anchored-comments columns lived only in
// MIGRATIONS before #33, so a fresh-install suite never caught a SCHEMA/MIGRATIONS
// desync for this table.
async function seedLegacyCommentsDatabase(): Promise<void> {
  await dropAllTables();
  await env.DB.prepare(
    `CREATE TABLE artifacts (
      id TEXT PRIMARY KEY,
      token_hash TEXT NOT NULL,
      title TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      favicon TEXT NOT NULL,
      format TEXT NOT NULL,
      encrypted INTEGER NOT NULL DEFAULT 0,
      current_version INTEGER NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )`,
  ).run();
  await env.DB.prepare(
    `CREATE TABLE comments (
      id TEXT PRIMARY KEY,
      artifact_id TEXT NOT NULL,
      author TEXT,
      body TEXT NOT NULL,
      created_at TEXT NOT NULL
    )`,
  ).run();
}

// The shape a deployed DB carries from the removed feedback channel: a
// project_ref column on artifacts and a feedback table with its index. The
// removal migration must shed all three.
async function seedRemovedFeedbackDatabase(): Promise<void> {
  await dropAllTables();
  await env.DB.prepare(
    `CREATE TABLE artifacts (
      id TEXT PRIMARY KEY,
      token_hash TEXT NOT NULL,
      channel_hash TEXT,
      title TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      favicon TEXT NOT NULL,
      format TEXT NOT NULL,
      encrypted INTEGER NOT NULL DEFAULT 0,
      current_version INTEGER NOT NULL,
      project_ref TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )`,
  ).run();
  await env.DB.prepare(
    `CREATE TABLE feedback (
      id TEXT PRIMARY KEY,
      artifact_id TEXT NOT NULL,
      project_ref TEXT,
      body TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending',
      created_at TEXT NOT NULL
    )`,
  ).run();
  await env.DB.prepare(
    `CREATE INDEX idx_feedback_artifact_status ON feedback(artifact_id, status)`,
  ).run();
}

describe("in-place schema migration", () => {
  it("backfills per-version metadata from the parent artifact", async () => {
    const id = "legacyid0001";
    await seedLegacyVersionsDatabase(id);

    const res = await exports.default.fetch(`${BASE}/api/artifacts/${id}`);
    expect(res.status).toBe(200);
    const meta = (await res.json()) as {
      title: string;
      versions: Array<{
        version: number;
        title: string;
        favicon: string;
        format: string;
        encrypted: boolean;
      }>;
    };
    expect(meta.title).toBe("Legacy Title");
    expect(meta.versions).toHaveLength(2);
    for (const version of meta.versions) {
      expect(version.title).toBe("Legacy Title");
      expect(version.favicon).toBe("📜");
      expect(version.format).toBe("html");
      expect(version.encrypted).toBe(false);
    }
  });

  it("numbers existing pages once, oldest first", async () => {
    await seedLegacyVersionsDatabase("legacyid0001");
    // Inserted newest first, so the numbers must follow created_at, not rowid.
    for (const [id, created] of [
      ["legacyid0003", "2026-03-01T00:00:00.000Z"],
      ["legacyid0002", "2026-02-01T00:00:00.000Z"],
    ]) {
      await env.DB.prepare(
        `INSERT INTO artifacts (id, token_hash, title, favicon, format, current_version, created_at, updated_at)
         VALUES (?, 'hash', 'T', '📜', 'html', 1, ?, ?)`,
      )
        .bind(id, created, created)
        .run();
    }
    await env.DB.prepare(
      "UPDATE artifacts SET created_at = '2026-01-01T00:00:00.000Z' WHERE id = 'legacyid0001'",
    ).run();

    await ensureSchemaForTests(env.DB);
    const numbers = async () =>
      (
        await env.DB.prepare(
          "SELECT id, number FROM artifacts ORDER BY number",
        ).all<{ id: string; number: number }>()
      ).results;
    expect(await numbers()).toEqual([
      { id: "legacyid0001", number: 1 },
      { id: "legacyid0002", number: 2 },
      { id: "legacyid0003", number: 3 },
    ]);

    // A second full run keeps every number.
    await forgetSchemaVersion();
    await ensureSchemaForTests(env.DB);
    expect((await numbers()).map((row) => row.number)).toEqual([1, 2, 3]);
  });

  it("adds every SCHEMA/MIGRATIONS comments column to a v1 database", async () => {
    await seedLegacyCommentsDatabase();
    expect(await columnNames("comments")).toEqual([
      "id",
      "artifact_id",
      "author",
      "body",
      "created_at",
    ]);

    await ensureSchemaForTests(env.DB);

    const columns = await columnNames("comments");
    for (const required of ["anchor", "delete_token_hash", "done"]) {
      expect(columns).toContain(required);
    }
  });

  it("retries after an unexpected migration failure instead of memoizing success", async () => {
    await dropAllTables();
    const bad = [
      "ALTER TABLE this_table_does_not_exist ADD COLUMN x TEXT",
    ] as const;

    await expect(
      ensureSchemaForTests(env.DB, { migrations: bad }),
    ).rejects.toThrow();

    // If the rejected attempt stayed memoized, this would return the same
    // rejection and never recover. Clearing the memo lets a later call succeed.
    await ensureSchemaForTests(env.DB);
    const columns = await columnNames("comments");
    for (const required of ["anchor", "delete_token_hash", "done"]) {
      expect(columns).toContain(required);
    }
  });

  it("drops the feedback table and project_ref column from a legacy database", async () => {
    await seedRemovedFeedbackDatabase();
    expect(await columnNames("feedback")).not.toEqual([]);
    expect(await columnNames("artifacts")).toContain("project_ref");

    await ensureSchemaForTests(env.DB);

    // Table gone (no columns), column gone, comments untouched.
    expect(await columnNames("feedback")).toEqual([]);
    expect(await columnNames("artifacts")).not.toContain("project_ref");
    expect(await columnNames("artifacts")).toContain("channel_hash");

    // Idempotent: a second pass re-runs DROP COLUMN against the now-absent
    // column and DROP …IF EXISTS against the gone table. All are tolerated
    // silently — if the DROP COLUMN's "no such column" were not, this would
    // reject and clear the memo, and it does not throw here.
    await forgetSchemaVersion();
    await ensureSchemaForTests(env.DB);
    expect(await columnNames("feedback")).toEqual([]);
    expect(await columnNames("artifacts")).not.toContain("project_ref");
  });

  it("still surfaces a 'no such column' that is NOT a DROP COLUMN", async () => {
    // The DROP COLUMN idempotency tolerance is scoped to DROP COLUMN statements.
    // A different migration that references a missing column must still reject
    // (clear the memo, warn) rather than be silently swallowed.
    await ensureSchemaForTests(env.DB);
    resetSchemaMemoForTests(env.DB);
    await expect(
      ensureSchemaForTests(env.DB, {
        migrations: ["UPDATE artifacts SET no_such_col = 1"],
      }),
    ).rejects.toThrow(/no such column/);
  });

  it("never makes one request wait on another request's stalled setup", async () => {
    await ensureSchemaForTests(env.DB);
    await forgetSchemaVersion();

    // One binding object, as every request in an isolate shares env.DB. While
    // `stall` is on, statements never settle, standing in for a request whose
    // I/O the runtime dropped mid-setup.
    let stall = true;
    const db = new Proxy(env.DB, {
      get(target, prop) {
        if (stall && prop === "prepare") return () => stalledStatement();
        if (stall && prop === "batch") return () => new Promise(() => {});
        const value = Reflect.get(target, prop);
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
    void ensureSchemaForTests(db);

    stall = false;
    const outcome = await Promise.race([
      ensureSchemaForTests(db).then(() => "done"),
      new Promise((resolve) => setTimeout(() => resolve("hung"), 2000)),
    ]);
    expect(outcome).toBe("done");
  });

  it("checks one marker row instead of re-running migrations on an up-to-date database", async () => {
    await ensureSchemaForTests(env.DB);
    resetSchemaMemoForTests(env.DB);

    let statements = 0;
    const counting = new Proxy(env.DB, {
      get(target, prop) {
        if (prop === "prepare") {
          return (sql: string) => {
            statements++;
            return target.prepare(sql);
          };
        }
        const value = Reflect.get(target, prop);
        return typeof value === "function" ? value.bind(target) : value;
      },
    });

    await ensureSchemaForTests(counting);
    expect(statements).toBe(1);
  });
});

// A statement whose every terminal call returns a promise that never settles.
function stalledStatement(): D1PreparedStatement {
  const pending = new Promise<never>(() => {});
  const stmt = {
    bind: () => stmt,
    first: () => pending,
    run: () => pending,
    all: () => pending,
    raw: () => pending,
  };
  return stmt as unknown as D1PreparedStatement;
}
