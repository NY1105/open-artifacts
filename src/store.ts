import type { OwnershipGrant, Visibility } from "./authorizer";
import type {
  Anchor,
  ArtifactFormat,
  ArtifactMeta,
  CommentInput,
  CommentMeta,
  CreateInput,
  EncryptionParams,
  HandoffCreateInput,
  HandoffMeta,
  OwnerPassword,
  OwnerWrap,
  UpdateInput,
  VersionMeta,
} from "./domain";
import { contentByteLength } from "./domain";
import type { SealedContentKey } from "./key-wrap";
import { generateId } from "./tokens";

export interface ArtifactRecord extends ArtifactMeta {
  tokenHash: string;
  channelHash: string | null;
  ownerId: string;
  orgId: string | null;
  visibility: Visibility;
  // Server-stored page state (src/state-api.ts). null: off for this page.
  stateMode: StateMode | null;
  // Short stable doc number (#N), from doc_numbers. Never reused.
  number: number | null;
  // The owner's copy of the current version's password (ciphertext), or null.
  // Listed for the owner key only (src/keys.ts GET /api/artifacts).
  ownerPassword: OwnerPassword | null;
}

// Who may write a page's state: "owner" (write token or owner key), "keys"
// (also viewer keys that open the page), "public" (anyone who can open it).
export type StateMode = "owner" | "keys" | "public";

export interface StateDoc {
  key: string;
  // Absent only in a ?since= list for docs older than the cursor.
  value?: unknown;
  version: number;
  updatedAt: string;
}

export type StateWrite =
  | { ok: true; doc: StateDoc }
  | { ok: false; reason: "conflict"; current: StateDoc | null }
  | { ok: false; reason: "full" };

// One record format for every key. role: "owner" | "viewer" today; the
// column is free text so later roles need no migration (the API refuses them
// until they are defined). scope: which pages a viewer key opens.
export type KeyRole = "owner" | "viewer";
export type KeyScope =
  | { all: true }
  | { groups: string[] }
  | { pages: string[] };

export interface AccessKeyMeta {
  id: string;
  label: string;
  role: KeyRole;
  scope: KeyScope;
  // The groups of a { groups } scope, else []. Kept for older CLIs and the chip.
  groups: string[];
  createdAt: string;
  expiresAt: string | null;
  revokedAt: string | null;
}

export interface NewAccessKey {
  label: string;
  role: KeyRole;
  scope: KeyScope;
  keyHash: string;
  expiresAt: string | null;
}

export interface StoredContent {
  body: string;
  encrypted: EncryptionParams | null;
}

export interface ArtifactStore {
  create(
    id: string,
    tokenHash: string,
    input: CreateInput,
    channelHash: string | null,
    ownership?: OwnershipGrant | null,
  ): Promise<ArtifactRecord>;
  get(id: string): Promise<ArtifactRecord | null>;
  // Directory listing (src/keys.ts GET /api/artifacts), newest first.
  listArtifacts(limit: number): Promise<ArtifactRecord[]>;
  findByChannel(channelHash: string): Promise<ArtifactRecord | null>;
  listVersions(id: string): Promise<VersionMeta[]>;
  getContent(id: string, version: number): Promise<StoredContent | null>;
  // Authoritative per-version encrypted flag without reading the ≤4 MiB body.
  // The versions-table flag can be stale on legacy mixed-encryption artifacts
  // (the ensureSchema backfill stamps it from the artifact's current state),
  // so the host route reads R2 object metadata instead.
  getContentMeta(
    id: string,
    version: number,
  ): Promise<{ encrypted: boolean } | null>;
  update(
    record: ArtifactRecord,
    input: UpdateInput,
  ): Promise<number | { conflict: true; currentVersion: number }>;
  replaceCurrent(
    record: ArtifactRecord,
    input: UpdateInput,
  ): Promise<number | { conflict: true; currentVersion: number }>;
  delete(id: string): Promise<void>;
  // orgId undefined keeps the current group; null clears it.
  updateVisibility(
    id: string,
    visibility: Visibility,
    orgId?: string | null,
  ): Promise<void>;

  // Access keys (src/keys.ts). Only the SHA-256 of a key is stored.
  addAccessKey(input: NewAccessKey): Promise<AccessKeyMeta>;
  listAccessKeys(): Promise<AccessKeyMeta[]>;
  // Active only: not revoked and not expired.
  findAccessKey(keyHash: string): Promise<AccessKeyMeta | null>;
  hasActiveOwnerKey(): Promise<boolean>;
  // Adds the owner's copy of the page key to one encrypted version.
  setOwnerWrap(id: string, version: number, wrap: OwnerWrap): Promise<boolean>;
  // Stores/reads the server-sealed page content key (for scoped teammate unlock).
  setContentKeyWrap(
    id: string,
    version: number,
    wrap: SealedContentKey,
  ): Promise<void>;
  getContentKeyWrap(
    id: string,
    version: number,
  ): Promise<SealedContentKey | null>;
  // Sets the owner's copy of the password, only while `version` is current
  // and encrypted (a later publish replaces or clears it).
  setOwnerPassword(
    id: string,
    version: number,
    copy: OwnerPassword,
  ): Promise<boolean>;
  revokeAccessKey(id: string): Promise<boolean>;
  listComments(artifactId: string): Promise<CommentMeta[]>;
  addComment(
    artifactId: string,
    input: CommentInput,
    deleteTokenHash?: string | null,
  ): Promise<CommentMeta>;
  getComment(
    commentId: string,
  ): Promise<{ artifactId: string; deleteTokenHash: string | null } | null>;
  setCommentDone(commentId: string, done: boolean): Promise<boolean>;
  deleteComment(commentId: string): Promise<void>;

  // Handoff recordings (webcam+mic + interaction events) for an artifact. Media
  // + events live in R2 under handoff/<artifactId>/<handoffId>/{media,events};
  // only metadata is in D1. createHandoff owns the R2 puts + D1 insert together
  // so an orphaned R2 object never survives a failed D1 write. deleteHandoff
  // returns false if the row does not exist (the route 404s).
  listHandoffs(artifactId: string): Promise<HandoffMeta[]>;
  createHandoff(
    artifactId: string,
    input: HandoffCreateInput,
    media: { body: ReadableStream | string | ArrayBuffer | Blob; size: number },
    events: { json: string; size: number },
    deleteTokenHash: string | null,
  ): Promise<HandoffMeta>;
  getHandoff(
    artifactId: string,
    handoffId: string,
  ): Promise<HandoffMeta | null>;
  getHandoffAuth(
    artifactId: string,
    handoffId: string,
  ): Promise<{ deleteTokenHash: string | null } | null>;
  getHandoffMedia(
    artifactId: string,
    handoffId: string,
  ): Promise<{ body: ReadableStream; mediaType: string } | null>;
  getHandoffEvents(
    artifactId: string,
    handoffId: string,
  ): Promise<string | null>;
  deleteHandoff(artifactId: string, handoffId: string): Promise<void>;

  // Server-stored page state (src/state-api.ts).
  setStateMode(id: string, mode: StateMode | null): Promise<void>;
  // since: docs updated at or after it carry their value; older ones only
  // key + version (the viewer's poll diff). No since: every value.
  listState(
    id: string,
    options: { prefix?: string; since?: string },
  ): Promise<StateDoc[]>;
  getState(id: string, key: string): Promise<StateDoc | null>;
  // ifVersion null: last write wins; 0: create only; n: only if at version n.
  putState(
    id: string,
    key: string,
    valueJson: string,
    ifVersion: number | null,
    maxDocs: number,
  ): Promise<StateWrite>;
  deleteState(
    id: string,
    key: string,
    ifVersion: number | null,
  ): Promise<
    { ok: true } | { ok: false; reason: "conflict"; current: StateDoc | null }
  >;

  // Whole-document annotations: freehand strokes and quote/point comments
  // (src/annotations-api.ts). Kept across versions; deleted with the page.
  listAnnotations(artifactId: string): Promise<AnnotationRecord[]>;
  countAnnotations(artifactId: string): Promise<number>;
  addAnnotation(
    artifactId: string,
    kind: AnnotationKind,
    version: number,
    payloadJson: string,
    deleteTokenHash: string | null,
  ): Promise<AnnotationRecord>;
  getAnnotationAuth(
    artifactId: string,
    annotationId: string,
  ): Promise<{
    id: string;
    kind: AnnotationKind;
    version: number;
    payload: string;
    deleteTokenHash: string | null;
    createdAt: string;
  } | null>;
  updateAnnotationPayload(
    artifactId: string,
    annotationId: string,
    payloadJson: string,
  ): Promise<AnnotationRecord | null>;
  deleteAnnotation(artifactId: string, annotationId: string): Promise<boolean>;
  deleteAnnotationsByIds(
    artifactId: string,
    annotationIds: string[],
  ): Promise<number>;
  clearAnnotations(artifactId: string): Promise<number>;
}

export type AnnotationKind = "stroke" | "comment";

export interface AnnotationRecord {
  id: string;
  artifactId: string;
  kind: AnnotationKind;
  version: number;
  payload: string;
  createdAt: string;
  updatedAt: string;
}

// Doc numbers (#N): this table hands out each number once. AUTOINCREMENT
// never reuses a number, even after the page that held it is deleted.
// artifacts.number copies it so every read stays a plain SELECT *.
const DOC_NUMBERS = `CREATE TABLE IF NOT EXISTS doc_numbers (
    n INTEGER PRIMARY KEY AUTOINCREMENT,
    artifact_id TEXT NOT NULL UNIQUE
  )`;

// Numbers every page that has none, oldest first. Runs as a migration (the
// backfill) and again before each create, so a page an older Worker version
// published during a deploy still gets its number on the next publish.
// ponytail: two scans of artifacts per publish; index number if it gets slow.
const NUMBER_UNNUMBERED = [
  `INSERT OR IGNORE INTO doc_numbers (artifact_id)
    SELECT id FROM artifacts WHERE number IS NULL ORDER BY created_at, id`,
  `UPDATE artifacts SET number = (SELECT n FROM doc_numbers WHERE artifact_id = artifacts.id)
    WHERE number IS NULL`,
];

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS artifacts (
    id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL,
    channel_hash TEXT,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    favicon TEXT NOT NULL,
    format TEXT NOT NULL,
    encrypted INTEGER NOT NULL DEFAULT 0,
    current_version INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    owner_id TEXT NOT NULL DEFAULT '',
    org_id TEXT,
    visibility TEXT NOT NULL DEFAULT 'public',
    state_mode TEXT,
    number INTEGER,
    owner_password TEXT
  )`,
  DOC_NUMBERS,
  `CREATE TABLE IF NOT EXISTS versions (
    artifact_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    label TEXT,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    favicon TEXT NOT NULL,
    format TEXT NOT NULL,
    encrypted INTEGER NOT NULL DEFAULT 0,
    size INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (artifact_id, version)
  )`,
  // anchor / delete_token_hash / done must also appear in MIGRATIONS below —
  // SCHEMA alone never upgrades an existing production DB (#33).
  `CREATE TABLE IF NOT EXISTS comments (
    id TEXT PRIMARY KEY,
    artifact_id TEXT NOT NULL,
    author TEXT,
    body TEXT NOT NULL,
    created_at TEXT NOT NULL,
    anchor TEXT,
    delete_token_hash TEXT,
    done INTEGER NOT NULL DEFAULT 0
  )`,
  `CREATE INDEX IF NOT EXISTS idx_comments_artifact_created
    ON comments(artifact_id, created_at)`,
  // Handoff recordings: a creator's webcam+mic walkthrough of an artifact.
  // media + events are R2 objects under handoff/<artifactId>/<handoffId>/; this
  // table holds only metadata. version pins a recording to the artifact
  // snapshot it was captured against so playback re-serves that frame.
  `CREATE TABLE IF NOT EXISTS handoffs (
    id TEXT PRIMARY KEY,
    artifact_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    duration_ms INTEGER NOT NULL,
    media_type TEXT NOT NULL,
    media_size INTEGER NOT NULL,
    events_size INTEGER NOT NULL,
    has_video INTEGER NOT NULL DEFAULT 1,
    has_audio INTEGER NOT NULL DEFAULT 1,
    has_blur INTEGER NOT NULL DEFAULT 0,
    author TEXT,
    delete_token_hash TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_handoffs_artifact_created
    ON handoffs(artifact_id, created_at)`,
  // Access keys: a viewer key opens pages whose org_id is one of its groups.
  // The owner key is not stored here (Worker secret OWNER_KEY_SHA256).
  `CREATE TABLE IF NOT EXISTS access_keys (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    groups TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    revoked_at TEXT,
    role TEXT NOT NULL DEFAULT 'viewer',
    scope TEXT,
    expires_at TEXT
  )`,
  // Server-stored page state: one row per (page, key). Kept across
  // versions; deleted with the page.
  `CREATE TABLE IF NOT EXISTS page_state (
    artifact_id TEXT NOT NULL,
    key TEXT NOT NULL,
    value TEXT NOT NULL,
    version INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (artifact_id, key)
  )`,
  // Whole-document annotations (strokes and quote/point comments).
  // Kept across versions; deleted with the page.
  `CREATE TABLE IF NOT EXISTS annotations (
    id TEXT PRIMARY KEY,
    artifact_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    payload TEXT NOT NULL,
    delete_token_hash TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_annotations_artifact_created
    ON annotations(artifact_id, created_at)`,
  // Server-sealed per-version content keys for revocable teammate unlock.
  `CREATE TABLE IF NOT EXISTS artifact_key_wraps (
    artifact_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    iv TEXT NOT NULL,
    wrapped_key TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (artifact_id, version)
  )`,
];

// Convention (#33): SCHEMA is the full current shape for fresh DBs; MIGRATIONS
// upgrades existing DBs to catch up. A column added after v1 must appear in
// BOTH — SCHEMA-only never reaches production; MIGRATIONS-only leaves fresh
// installs depending on an ALTER. MIGRATIONS also carries *removals*: when a
// column/table is dropped from SCHEMA, a DROP is appended here so deployed DBs
// shed it (fresh DBs never had it — see the error tolerance below).
//
// Each ADD errors if the column already exists, which is fine — the column is
// there. The unique index makes channel binding race-safe: concurrent first
// publishes to one channel can only mint one artifact (SQLite allows any
// number of NULLs, so channel-less artifacts are unaffected).
const MIGRATIONS = [
  `ALTER TABLE artifacts ADD COLUMN channel_hash TEXT`,
  `ALTER TABLE versions ADD COLUMN title TEXT NOT NULL DEFAULT ''`,
  `ALTER TABLE versions ADD COLUMN description TEXT NOT NULL DEFAULT ''`,
  `ALTER TABLE versions ADD COLUMN favicon TEXT NOT NULL DEFAULT ''`,
  `ALTER TABLE versions ADD COLUMN format TEXT NOT NULL DEFAULT 'html'`,
  `ALTER TABLE versions ADD COLUMN encrypted INTEGER NOT NULL DEFAULT 0`,
  `CREATE UNIQUE INDEX IF NOT EXISTS idx_artifacts_channel_hash ON artifacts(channel_hash)`,
  // Anchored comments (#5): nullable JSON anchor + per-comment delete-token hash.
  // Legacy rows read NULL for both — unanchored and owner-removable only.
  `ALTER TABLE comments ADD COLUMN anchor TEXT`,
  `ALTER TABLE comments ADD COLUMN delete_token_hash TEXT`,
  // Soft "done" / resolved flag — open toggle for all viewers (not delete).
  `ALTER TABLE comments ADD COLUMN done INTEGER NOT NULL DEFAULT 0`,
  // One key record format: role, scope, expiry. Old rows read role "viewer"
  // and a NULL scope, which means { groups: <groups column> }.
  `ALTER TABLE access_keys ADD COLUMN role TEXT NOT NULL DEFAULT 'viewer'`,
  `ALTER TABLE access_keys ADD COLUMN scope TEXT`,
  `ALTER TABLE access_keys ADD COLUMN expires_at TEXT`,
  // Feedback channel removed: drop its table/index and the artifacts.project_ref
  // column it fed. IF EXISTS makes the table/index drops idempotent no-ops; the
  // column drop throws "no such column" once gone and on fresh DBs, which the
  // error tolerance treats as expected.
  `DROP INDEX IF EXISTS idx_feedback_artifact_status`,
  `DROP TABLE IF EXISTS feedback`,
  `ALTER TABLE artifacts DROP COLUMN project_ref`,
  `ALTER TABLE artifacts ADD COLUMN owner_id TEXT NOT NULL DEFAULT ''`,
  `ALTER TABLE artifacts ADD COLUMN org_id TEXT`,
  `ALTER TABLE artifacts ADD COLUMN visibility TEXT NOT NULL DEFAULT 'public'`,
  `CREATE INDEX IF NOT EXISTS idx_artifacts_owner ON artifacts(owner_id)`,
  `CREATE INDEX IF NOT EXISTS idx_artifacts_org ON artifacts(org_id)`,
  // Handoff recordings (new table): idempotent CREATE so an existing DB picks
  // it up on first request; a fresh DB already has it from SCHEMA above.
  `CREATE TABLE IF NOT EXISTS handoffs (
    id TEXT PRIMARY KEY,
    artifact_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    duration_ms INTEGER NOT NULL,
    media_type TEXT NOT NULL,
    media_size INTEGER NOT NULL,
    events_size INTEGER NOT NULL,
    has_video INTEGER NOT NULL DEFAULT 1,
    has_audio INTEGER NOT NULL DEFAULT 1,
    has_blur INTEGER NOT NULL DEFAULT 0,
    author TEXT,
    delete_token_hash TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_handoffs_artifact_created
    ON handoffs(artifact_id, created_at)`,
  // has_blur added after the initial handoffs table shipped: existing DBs got
  // the table from the CREATE TABLE IF NOT EXISTS above but without this
  // column. The ALTER is idempotent (duplicate-column error swallowed by
  // isExpectedMigrationError). Fresh DBs already have it from SCHEMA.
  `ALTER TABLE handoffs ADD COLUMN has_blur INTEGER NOT NULL DEFAULT 0`,
  // Per-version handoffs: the id is now scoped by version
  // (h<artifactId>_v<version>) so each version keeps its own recording. Legacy
  // single-handoff rows (h<artifactId>, no _v suffix) are wiped so a stale
  // one-per-artifact row can't shadow the new version-scoped recording for the
  // same version. Idempotent - a second run matches zero rows. R2 media for the
  // wiped rows is NOT swept here (SQL can't touch R2); the artifact-delete
  // prefix sweep handoff/<artifactId>/ covers them when the artifact goes.
  `DELETE FROM handoffs WHERE id NOT LIKE '%\\_v%' ESCAPE '\\'`,
  // Access keys: a viewer key opens pages whose org_id is one of its groups.
  // The owner key is not stored here (Worker secret OWNER_KEY_SHA256).
  `CREATE TABLE IF NOT EXISTS access_keys (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    groups TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    revoked_at TEXT,
    role TEXT NOT NULL DEFAULT 'viewer',
    scope TEXT,
    expires_at TEXT
  )`,
  // Server-stored page state (src/state-api.ts).
  `ALTER TABLE artifacts ADD COLUMN state_mode TEXT`,
  `ALTER TABLE artifacts ADD COLUMN owner_password TEXT`,
  `CREATE TABLE IF NOT EXISTS page_state (
    artifact_id TEXT NOT NULL,
    key TEXT NOT NULL,
    value TEXT NOT NULL,
    version INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (artifact_id, key)
  )`,
  `ALTER TABLE artifacts ADD COLUMN number INTEGER`,
  DOC_NUMBERS,
  ...NUMBER_UNNUMBERED,
  // Whole-document annotations (new table): idempotent CREATE so existing
  // production D1 databases pick it up on first request.
  `CREATE TABLE IF NOT EXISTS annotations (
    id TEXT PRIMARY KEY,
    artifact_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    payload TEXT NOT NULL,
    delete_token_hash TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_annotations_artifact_created
    ON annotations(artifact_id, created_at)`,
  // Server-sealed per-version content keys for revocable teammate unlock.
  `CREATE TABLE IF NOT EXISTS artifact_key_wraps (
    artifact_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    iv TEXT NOT NULL,
    wrapped_key TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (artifact_id, version)
  )`,
];

// After the ALTERs above add columns to existing rows with empty defaults,
// backfill those rows from the parent artifact so historical versions keep
// their metadata. Runs once per fresh column; a no-op once data is present.
const BACKFILL = `
UPDATE versions
SET title = (SELECT title FROM artifacts WHERE artifacts.id = versions.artifact_id),
    description = (SELECT description FROM artifacts WHERE artifacts.id = versions.artifact_id),
    favicon = (SELECT favicon FROM artifacts WHERE artifacts.id = versions.artifact_id),
    format = (SELECT format FROM artifacts WHERE artifacts.id = versions.artifact_id),
    encrypted = (SELECT encrypted FROM artifacts WHERE artifacts.id = versions.artifact_id)
WHERE title = '' AND favicon = ''
`;

// "duplicate column name": an ADD already ran on this database.
// "UNIQUE constraint failed": the index cannot cover legacy duplicate rows.
// "no such column" on a DROP COLUMN: the column is already gone — every re-run
//   after the first, and every fresh DB where SCHEMA never defined it. Scoped
//   to DROP COLUMN by inspecting the statement, so an unrelated "no such
//   column" from a future migration still surfaces instead of being swallowed.
// Anything else is a genuine failure worth surfacing in the logs.
const isExpectedMigrationError = (error: unknown, sql: string): boolean => {
  if (!(error instanceof Error)) return false;
  if (/\bdrop column\b/i.test(sql) && /no such column/.test(error.message)) {
    return true;
  }
  return /duplicate column name|UNIQUE constraint failed/.test(error.message);
};

// Fingerprint of every statement ensureSchema runs (FNV-1a). Stored in
// schema_meta once the full list succeeds, so a cold isolate on an up-to-date
// database spends one query on setup instead of ~30 sequential round trips.
// Editing SCHEMA, MIGRATIONS, or BACKFILL changes it, so nobody bumps it by hand.
const SCHEMA_VERSION = (() => {
  let hash = 0x811c9dc5;
  for (const char of [...SCHEMA, ...MIGRATIONS, BACKFILL].join("\n")) {
    hash ^= char.codePointAt(0) ?? 0;
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash.toString(16);
})();

const SCHEMA_META = `CREATE TABLE IF NOT EXISTS schema_meta (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  version TEXT NOT NULL
)`;

// Memoizes only *finished* setups, per database, so a second binding (or a
// fresh test database in the same isolate) never skips its own setup. The
// in-flight promise is deliberately NOT shared: an isolate serves many
// requests, and a request awaiting a promise another request started hangs
// forever if that request's I/O is dropped — that hung every D1 route on one
// custom domain (2026-10-26). Concurrent cold requests each run their own
// (idempotent) setup instead. A failed attempt memoizes nothing, so a
// transient D1 error or an unexpected migration failure (#33) is retried on
// the next request rather than remembered as success.
const schemaReady = new WeakSet<D1Database>();

type EnsureSchemaOptions = {
  // Test-only override: run these instead of MIGRATIONS (skips BACKFILL and
  // the schema_meta fast path).
  migrations?: readonly string[];
};

async function appliedSchemaVersion(db: D1Database): Promise<string | null> {
  try {
    return await db
      .prepare("SELECT version FROM schema_meta WHERE id = 1")
      .first<string>("version");
  } catch {
    // No schema_meta table yet: a fresh DB or one from before the marker.
    return null;
  }
}

async function ensureSchema(
  db: D1Database,
  options?: EnsureSchemaOptions,
): Promise<void> {
  if (schemaReady.has(db)) return;
  const migrations = options?.migrations ?? MIGRATIONS;
  const fullRun = options?.migrations === undefined;
  if (fullRun && (await appliedSchemaVersion(db)) === SCHEMA_VERSION) {
    schemaReady.add(db);
    return;
  }
  await db.batch(SCHEMA.map((sql) => db.prepare(sql)));
  // Statements run via prepare(), not exec(): exec() splits its input on
  // newlines and rejects multi-line statements like BACKFILL. Sequential,
  // not parallel: the unique index depends on the channel_hash ALTER having
  // run first on a pre-channel database. Expected failures (column already
  // added, or an index blocked by legacy duplicate rows) stay silent;
  // anything else rejects so nothing is memoized and the next request retries.
  for (const sql of migrations) {
    try {
      await db.prepare(sql).run();
    } catch (error) {
      if (!isExpectedMigrationError(error, sql)) {
        console.warn("migration failed:", sql, error);
        throw error;
      }
    }
  }
  if (fullRun) {
    // Backfill historical version rows that got empty defaults from the
    // ALTER above. No-op once rows are populated. A real failure must reject
    // so we do not record success and skip the backfill forever (#33).
    await db.prepare(BACKFILL).run();
    await db.batch([
      db.prepare(SCHEMA_META),
      db
        .prepare(
          `INSERT INTO schema_meta (id, version) VALUES (1, ?)
           ON CONFLICT (id) DO UPDATE SET version = excluded.version`,
        )
        .bind(SCHEMA_VERSION),
    ]);
  }
  schemaReady.add(db);
}

/** @internal Test hook — production callers go through D1R2Store. */
export async function ensureSchemaForTests(
  db: D1Database,
  options?: EnsureSchemaOptions,
): Promise<void> {
  return ensureSchema(db, options);
}

/** @internal Clears the per-DB schema memo between migration tests. */
export function resetSchemaMemoForTests(db: D1Database): void {
  schemaReady.delete(db);
}

interface ArtifactRow {
  id: string;
  token_hash: string;
  channel_hash: string | null;
  title: string;
  description: string;
  favicon: string;
  format: string;
  encrypted: number;
  current_version: number;
  created_at: string;
  updated_at: string;
  owner_id: string;
  org_id: string | null;
  visibility: string;
  state_mode: string | null;
  number: number | null;
  owner_password: string | null;
}

function toRecord(row: ArtifactRow): ArtifactRecord {
  return {
    id: row.id,
    tokenHash: row.token_hash,
    channelHash: row.channel_hash,
    title: row.title,
    description: row.description,
    favicon: row.favicon,
    format: row.format as ArtifactFormat,
    encrypted: row.encrypted === 1,
    currentVersion: row.current_version,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    ownerId: row.owner_id ?? "",
    orgId: row.org_id ?? null,
    visibility: (row.visibility ?? "public") as Visibility,
    stateMode: (row.state_mode ?? null) as StateMode | null,
    number: row.number ?? null,
    ownerPassword: row.owner_password
      ? (JSON.parse(row.owner_password) as OwnerPassword)
      : null,
  };
}

const ownerPasswordColumn = (input: { encrypted: EncryptionParams | null }) =>
  input.encrypted?.ownerPassword
    ? JSON.stringify(input.encrypted.ownerPassword)
    : null;

interface AccessKeyRow {
  id: string;
  label: string;
  groups: string;
  created_at: string;
  revoked_at: string | null;
  role: string;
  scope: string | null;
  expires_at: string | null;
}

const KEY_COLUMNS =
  "id, label, groups, created_at, revoked_at, role, scope, expires_at";

const toAccessKey = (row: AccessKeyRow): AccessKeyMeta => {
  const scope: KeyScope =
    row.scope === null
      ? { groups: JSON.parse(row.groups) as string[] }
      : (JSON.parse(row.scope) as KeyScope);
  return {
    id: row.id,
    label: row.label,
    // ponytail: an unknown role reads as viewer with its scope, never owner.
    role: row.role === "owner" ? "owner" : "viewer",
    scope,
    groups: "groups" in scope ? scope.groups : [],
    createdAt: row.created_at,
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at,
  };
};

const defaultOwnership = (): OwnershipGrant => ({
  ownerId: "",
  orgId: null,
  visibility: "public",
});

const contentKey = (id: string, version: number) => `content/${id}/${version}`;

// Derive a stable, deterministic handoff id from the artifact id + version so
// re-records of the SAME version overwrite the same D1 row + R2 keys in place
// (race-free), while different versions keep independent recordings. The "h"
// prefix keeps the handoff id visually distinct from the artifact id while
// staying in the same URL-safe alphabet; the `_v<N>` suffix scopes the row.
// Two concurrent POSTs for the same artifact+version resolve to the same id
// and the ON CONFLICT DO UPDATE makes the last COMMIT win - no
// list/delete/create window, no orphaned media. Legacy single-handoff rows
// (h<artifactId>, no suffix) are wiped by a MIGRATIONS DELETE on first deploy
// of this change; their R2 media is swept by the artifact-delete prefix sweep.
const handoffIdFor = (artifactId: string, version: number): string =>
  `h${artifactId}_v${version}`;

interface Envelope extends EncryptionParams {
  v: 1;
  alg: "AES-GCM";
  kdf: "PBKDF2-SHA256";
  ciphertext: string;
}

function contentObjectBody(
  content: string,
  encrypted: EncryptionParams | null,
): string {
  if (encrypted === null) return content;
  const envelope: Envelope = {
    v: 1,
    alg: "AES-GCM",
    kdf: "PBKDF2-SHA256",
    iterations: encrypted.iterations,
    salt: encrypted.salt,
    iv: encrypted.iv,
    ...(encrypted.ownerWrap ? { ownerWrap: encrypted.ownerWrap } : {}),
    ciphertext: content,
  };
  return JSON.stringify(envelope);
}

// The database clock as ISO-8601 with milliseconds, like Date.toISOString().
const DB_NOW = "strftime('%Y-%m-%dT%H:%M:%fZ', 'now')";

interface StateRow {
  key: string;
  value: string | null;
  version: number;
  updated_at: string;
}

const toStateDoc = (row: StateRow): StateDoc => ({
  key: row.key,
  ...(row.value === null ? {} : { value: JSON.parse(row.value) }),
  version: row.version,
  updatedAt: row.updated_at,
});

export class D1R2Store implements ArtifactStore {
  constructor(
    private readonly db: D1Database,
    private readonly bucket: R2Bucket,
  ) {}

  async create(
    id: string,
    tokenHash: string,
    input: CreateInput,
    channelHash: string | null,
    ownership: OwnershipGrant | null = null,
  ): Promise<ArtifactRecord> {
    await ensureSchema(this.db);
    const grant = ownership ?? defaultOwnership();
    const now = new Date().toISOString();
    const encrypted = input.encrypted !== null;
    await this.bucket.put(
      contentKey(id, 1),
      contentObjectBody(input.content, input.encrypted),
      {
        customMetadata: { encrypted: encrypted ? "1" : "0" },
      },
    );
    const insert = this.db.batch([
      ...NUMBER_UNNUMBERED.map((sql) => this.db.prepare(sql)),
      this.db
        .prepare("INSERT INTO doc_numbers (artifact_id) VALUES (?) RETURNING n")
        .bind(id),
      this.db
        .prepare(
          `INSERT INTO artifacts (id, token_hash, channel_hash, title, description, favicon, format, encrypted, current_version, created_at, updated_at, owner_id, org_id, visibility, number, owner_password)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, (SELECT n FROM doc_numbers WHERE artifact_id = ?), ?)`,
        )
        .bind(
          id,
          tokenHash,
          channelHash,
          input.title,
          input.description,
          input.favicon,
          input.format,
          input.encrypted ? 1 : 0,
          now,
          now,
          grant.ownerId,
          grant.orgId,
          grant.visibility,
          id,
          ownerPasswordColumn(input),
        ),
      this.db
        .prepare(
          `INSERT INTO versions (artifact_id, version, label, title, description, favicon, format, encrypted, size, created_at)
           VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          id,
          input.label,
          input.title,
          input.description,
          input.favicon,
          input.format,
          input.encrypted ? 1 : 0,
          contentByteLength(input.content),
          now,
        ),
    ]);
    // The unique channel index makes a failed insert an expected outcome of
    // racing first publishes; sweep the object written above so the discarded
    // id leaves nothing behind in the bucket.
    const results = await insert.catch(async (error) => {
      await this.bucket.delete(contentKey(id, 1)).catch(() => {});
      throw error;
    });
    const number = (
      results[NUMBER_UNNUMBERED.length].results[0] as { n: number }
    ).n;
    return {
      id,
      tokenHash,
      channelHash,
      title: input.title,
      description: input.description,
      favicon: input.favicon,
      format: input.format,
      encrypted: input.encrypted !== null,
      currentVersion: 1,
      createdAt: now,
      updatedAt: now,
      ownerId: grant.ownerId,
      orgId: grant.orgId,
      visibility: grant.visibility,
      stateMode: null,
      number,
      ownerPassword: input.encrypted?.ownerPassword ?? null,
    };
  }

  async get(id: string): Promise<ArtifactRecord | null> {
    await ensureSchema(this.db);
    const row = await this.db
      .prepare("SELECT * FROM artifacts WHERE id = ?")
      .bind(id)
      .first<ArtifactRow>();
    return row ? toRecord(row) : null;
  }

  async listArtifacts(limit: number): Promise<ArtifactRecord[]> {
    await ensureSchema(this.db);
    const { results } = await this.db
      .prepare("SELECT * FROM artifacts ORDER BY updated_at DESC, id LIMIT ?")
      .bind(limit)
      .all<ArtifactRow>();
    return results.map(toRecord);
  }

  async findByChannel(channelHash: string): Promise<ArtifactRecord | null> {
    await ensureSchema(this.db);
    // The unique index caps this at one row; ORDER BY keeps the pick
    // deterministic (oldest binding wins, id as tiebreaker) on a legacy DB
    // where duplicates predate the index.
    const row = await this.db
      .prepare(
        "SELECT * FROM artifacts WHERE channel_hash = ? ORDER BY created_at, id LIMIT 1",
      )
      .bind(channelHash)
      .first<ArtifactRow>();
    return row ? toRecord(row) : null;
  }

  async listVersions(id: string): Promise<VersionMeta[]> {
    await ensureSchema(this.db);
    const { results } = await this.db
      .prepare(
        `SELECT version, label, title, description, favicon, format, encrypted, size, created_at
         FROM versions WHERE artifact_id = ? ORDER BY version ASC`,
      )
      .bind(id)
      .all<{
        version: number;
        label: string | null;
        title: string;
        description: string;
        favicon: string;
        format: string;
        encrypted: number;
        size: number;
        created_at: string;
      }>();
    return results.map((row) => ({
      version: row.version,
      label: row.label,
      title: row.title,
      description: row.description,
      favicon: row.favicon,
      format: row.format as ArtifactFormat,
      encrypted: row.encrypted === 1,
      size: row.size,
      createdAt: row.created_at,
    }));
  }

  async getContent(id: string, version: number): Promise<StoredContent | null> {
    const object = await this.bucket.get(contentKey(id, version));
    if (object === null) return null;
    const body = await object.text();
    // Per-version flag, not the artifact's current state: an artifact can
    // switch between encrypted and plain across versions, and each version
    // must be parsed by its own encryption state.
    const encrypted = object.customMetadata?.encrypted === "1";
    if (encrypted) {
      const envelope = JSON.parse(body) as Envelope;
      return {
        body: envelope.ciphertext,
        encrypted: {
          salt: envelope.salt,
          iv: envelope.iv,
          iterations: envelope.iterations,
          ...(envelope.ownerWrap ? { ownerWrap: envelope.ownerWrap } : {}),
        },
      };
    }
    return { body, encrypted: null };
  }

  async getContentMeta(
    id: string,
    version: number,
  ): Promise<{ encrypted: boolean } | null> {
    // head() returns the R2 object's metadata without streaming the body —
    // the authoritative per-version encrypted flag, which the versions-table
    // flag is not on legacy mixed-encryption artifacts.
    const object = await this.bucket.head(contentKey(id, version));
    if (object === null) return null;
    return { encrypted: object.customMetadata?.encrypted === "1" };
  }

  async update(
    record: ArtifactRecord,
    input: UpdateInput,
  ): Promise<number | { conflict: true; currentVersion: number }> {
    const now = new Date().toISOString();
    const version = record.currentVersion + 1;
    const encrypted = input.encrypted !== null;

    // Compare-and-swap on D1 first: only advance current_version if it still
    // matches the snapshot we read. This makes concurrent PUTs safe — exactly
    // one wins, the rest get a conflict — and we only write R2 once D1 has
    // accepted the new version, so an R2 object is never orphaned from D1.
    const claimed = await this.db
      .prepare(
        `UPDATE artifacts
         SET title = ?, description = ?, favicon = ?, format = ?, encrypted = ?, owner_password = ?, current_version = ?, updated_at = ?
         WHERE id = ? AND current_version = ?`,
      )
      .bind(
        input.title ?? record.title,
        input.description ?? record.description,
        input.favicon ?? record.favicon,
        input.format ?? record.format,
        input.encrypted ? 1 : 0,
        ownerPasswordColumn(input),
        version,
        now,
        record.id,
        record.currentVersion,
      )
      .run();

    if (claimed.meta.changes === 0) {
      const fresh = await this.get(record.id);
      return {
        conflict: true,
        currentVersion: fresh?.currentVersion ?? version,
      };
    }

    const vTitle = input.title ?? record.title;
    const vDescription = input.description ?? record.description;
    const vFavicon = input.favicon ?? record.favicon;
    const vFormat = input.format ?? record.format;

    try {
      await this.bucket.put(
        contentKey(record.id, version),
        contentObjectBody(input.content, input.encrypted),
        { customMetadata: { encrypted: encrypted ? "1" : "0" } },
      );
      await this.db
        .prepare(
          `INSERT INTO versions (artifact_id, version, label, title, description, favicon, format, encrypted, size, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          record.id,
          version,
          input.label,
          vTitle,
          vDescription,
          vFavicon,
          vFormat,
          input.encrypted ? 1 : 0,
          contentByteLength(input.content),
          now,
        )
        .run();
    } catch (error) {
      // The claim above already points the artifact at this version. Without
      // its content and versions row the page's link would answer 404 until
      // the next publish, so give the claim back. The WHERE keeps a newer
      // publish that landed meanwhile.
      await this.db
        .prepare(
          `UPDATE artifacts
           SET title = ?, description = ?, favicon = ?, format = ?, encrypted = ?, owner_password = ?, current_version = ?, updated_at = ?
           WHERE id = ? AND current_version = ?`,
        )
        .bind(
          record.title,
          record.description,
          record.favicon,
          record.format,
          record.encrypted ? 1 : 0,
          record.ownerPassword ? JSON.stringify(record.ownerPassword) : null,
          record.currentVersion,
          record.updatedAt,
          record.id,
          version,
        )
        .run();
      throw error;
    }

    return version;
  }

  async replaceCurrent(
    record: ArtifactRecord,
    input: UpdateInput,
  ): Promise<number | { conflict: true; currentVersion: number }> {
    let now = new Date().toISOString();
    if (now === record.updatedAt) {
      now = new Date(Date.now() + 1).toISOString();
    }
    const version = record.currentVersion;
    const encrypted = input.encrypted !== null;
    const title = input.title ?? record.title;
    const description = input.description ?? record.description;
    const favicon = input.favicon ?? record.favicon;
    const format = input.format ?? record.format;

    // Live edits intentionally keep the current version number. The CAS still
    // protects the in-place replacement from overwriting a normal versioned
    // or another Live update that landed after the browser/agent read its
    // snapshot. updated_at is the mutation marker because current_version is
    // intentionally unchanged by this operation.
    const claimed = await this.db
      .prepare(
        `UPDATE artifacts
         SET title = ?, description = ?, favicon = ?, format = ?, encrypted = ?, owner_password = ?, updated_at = ?
         WHERE id = ? AND current_version = ? AND updated_at = ?`,
      )
      .bind(
        title,
        description,
        favicon,
        format,
        encrypted ? 1 : 0,
        ownerPasswordColumn(input),
        now,
        record.id,
        record.currentVersion,
        record.updatedAt,
      )
      .run();

    if (claimed.meta.changes === 0) {
      const fresh = await this.get(record.id);
      return {
        conflict: true,
        currentVersion: fresh?.currentVersion ?? version,
      };
    }

    await this.bucket.put(
      contentKey(record.id, version),
      contentObjectBody(input.content, input.encrypted),
      { customMetadata: { encrypted: encrypted ? "1" : "0" } },
    );

    // Keep the history row for this version, but refresh the metadata and size
    // that the version picker displays. Its original created_at remains the
    // creation time of the version, not the time of a later Live edit.
    const updated = await this.db
      .prepare(
        `UPDATE versions
         SET label = ?, title = ?, description = ?, favicon = ?, format = ?, encrypted = ?, size = ?
         WHERE artifact_id = ? AND version = ?`,
      )
      .bind(
        input.label,
        title,
        description,
        favicon,
        format,
        encrypted ? 1 : 0,
        contentByteLength(input.content),
        record.id,
        version,
      )
      .run();

    // All current artifacts have a matching versions row, but inserting here
    // keeps a legacy database repairable if that row was missing already.
    if (updated.meta.changes === 0) {
      await this.db
        .prepare(
          `INSERT INTO versions (artifact_id, version, label, title, description, favicon, format, encrypted, size, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          record.id,
          version,
          input.label,
          title,
          description,
          favicon,
          format,
          encrypted ? 1 : 0,
          contentByteLength(input.content),
          record.updatedAt,
        )
        .run();
    }

    return version;
  }

  async delete(id: string): Promise<void> {
    await ensureSchema(this.db);
    // list() returns at most 1000 keys per page (delete() accepts at most as
    // many), so drain page by page — an artifact republished from a channel
    // can easily accumulate more versions than one page holds. The same drain
    // sweeps handoff media+events (handoff/<id>/) alongside content/<id>/.
    for (const prefix of [`content/${id}/`, `handoff/${id}/`]) {
      for (;;) {
        const page = await this.bucket.list({ prefix });
        if (page.objects.length > 0) {
          await this.bucket.delete(page.objects.map((o) => o.key));
        }
        if (!page.truncated) break;
      }
    }
    await this.db.batch([
      this.db.prepare("DELETE FROM versions WHERE artifact_id = ?").bind(id),
      this.db.prepare("DELETE FROM artifacts WHERE id = ?").bind(id),
      this.db.prepare("DELETE FROM comments WHERE artifact_id = ?").bind(id),
      this.db.prepare("DELETE FROM handoffs WHERE artifact_id = ?").bind(id),
      this.db.prepare("DELETE FROM page_state WHERE artifact_id = ?").bind(id),
      this.db.prepare("DELETE FROM annotations WHERE artifact_id = ?").bind(id),
      this.db
        .prepare("DELETE FROM artifact_key_wraps WHERE artifact_id = ?")
        .bind(id),
      this.db.prepare("DELETE FROM doc_numbers WHERE artifact_id = ?").bind(id),
    ]);
  }

  async setStateMode(id: string, mode: StateMode | null): Promise<void> {
    await ensureSchema(this.db);
    await this.db
      .prepare("UPDATE artifacts SET state_mode = ? WHERE id = ?")
      .bind(mode, id)
      .run();
  }

  async listState(
    id: string,
    options: { prefix?: string; since?: string },
  ): Promise<StateDoc[]> {
    await ensureSchema(this.db);
    const prefix = options.prefix ?? "";
    // ponytail: the doc cap (MAX_STATE_DOCS) bounds this list; page it if
    // the cap grows.
    const { results } = await this.db
      .prepare(
        `SELECT key, version, updated_at,
           CASE WHEN ? IS NULL OR updated_at >= ? THEN value END AS value
         FROM page_state
         WHERE artifact_id = ? AND substr(key, 1, ?) = ?
         ORDER BY key`,
      )
      .bind(
        options.since ?? null,
        options.since ?? null,
        id,
        prefix.length,
        prefix,
      )
      .all<StateRow>();
    return results.map(toStateDoc);
  }

  async getState(id: string, key: string): Promise<StateDoc | null> {
    await ensureSchema(this.db);
    const row = await this.db
      .prepare(
        "SELECT key, value, version, updated_at FROM page_state WHERE artifact_id = ? AND key = ?",
      )
      .bind(id, key)
      .first<StateRow>();
    return row ? toStateDoc(row) : null;
  }

  async putState(
    id: string,
    key: string,
    valueJson: string,
    ifVersion: number | null,
    maxDocs: number,
  ): Promise<StateWrite> {
    await ensureSchema(this.db);
    // updated_at comes from the database clock, not the Worker's, so every
    // write orders on one clock (the viewer's ?since= poll relies on it).
    let row: { version: number; updated_at: string } | null;
    if (ifVersion !== null && ifVersion > 0) {
      row = await this.db
        .prepare(
          `UPDATE page_state SET value = ?, version = version + 1, updated_at = ${DB_NOW}
           WHERE artifact_id = ? AND key = ? AND version = ?
           RETURNING version, updated_at`,
        )
        .bind(valueJson, id, key, ifVersion)
        .first();
    } else {
      // One statement checks the cap and writes, so racing writers cannot
      // push a page past it. An existing key never counts as a new doc.
      const onConflict =
        ifVersion === 0
          ? "DO NOTHING"
          : "DO UPDATE SET value = excluded.value, version = page_state.version + 1, updated_at = excluded.updated_at";
      row = await this.db
        .prepare(
          `INSERT INTO page_state (artifact_id, key, value, version, updated_at)
           SELECT ?, ?, ?, 1, ${DB_NOW}
           WHERE EXISTS (SELECT 1 FROM page_state WHERE artifact_id = ? AND key = ?)
              OR (SELECT COUNT(*) FROM page_state WHERE artifact_id = ?) < ?
           ON CONFLICT (artifact_id, key) ${onConflict}
           RETURNING version, updated_at`,
        )
        .bind(id, key, valueJson, id, key, id, maxDocs)
        .first();
    }
    if (row) {
      return {
        ok: true,
        doc: {
          key,
          value: JSON.parse(valueJson),
          version: row.version,
          updatedAt: row.updated_at,
        },
      };
    }
    const current = await this.getState(id, key);
    // A failed insert of a missing key means the page is full; a failed
    // ifVersion n (or a create of an existing key) is a conflict.
    if (current === null && (ifVersion === null || ifVersion === 0)) {
      return { ok: false, reason: "full" };
    }
    return { ok: false, reason: "conflict", current };
  }

  async deleteState(
    id: string,
    key: string,
    ifVersion: number | null,
  ): Promise<
    { ok: true } | { ok: false; reason: "conflict"; current: StateDoc | null }
  > {
    await ensureSchema(this.db);
    if (ifVersion === null) {
      await this.db
        .prepare("DELETE FROM page_state WHERE artifact_id = ? AND key = ?")
        .bind(id, key)
        .run();
      return { ok: true };
    }
    const done = await this.db
      .prepare(
        "DELETE FROM page_state WHERE artifact_id = ? AND key = ? AND version = ?",
      )
      .bind(id, key, ifVersion)
      .run();
    if (done.meta.changes > 0) return { ok: true };
    return {
      ok: false,
      reason: "conflict",
      current: await this.getState(id, key),
    };
  }

  async updateVisibility(
    id: string,
    visibility: Visibility,
    orgId?: string | null,
  ): Promise<void> {
    await ensureSchema(this.db);
    const now = new Date().toISOString();
    const statement =
      orgId === undefined
        ? this.db
            .prepare(
              "UPDATE artifacts SET visibility = ?, updated_at = ? WHERE id = ?",
            )
            .bind(visibility, now, id)
        : this.db
            .prepare(
              "UPDATE artifacts SET visibility = ?, org_id = ?, updated_at = ? WHERE id = ?",
            )
            .bind(visibility, orgId, now, id);
    await statement.run();
  }

  async addAccessKey(input: NewAccessKey): Promise<AccessKeyMeta> {
    await ensureSchema(this.db);
    const meta: AccessKeyMeta = {
      id: generateId(),
      label: input.label,
      role: input.role,
      scope: input.scope,
      groups: "groups" in input.scope ? input.scope.groups : [],
      createdAt: new Date().toISOString(),
      expiresAt: input.expiresAt,
      revokedAt: null,
    };
    await this.db
      .prepare(
        "INSERT INTO access_keys (id, label, groups, key_hash, created_at, role, scope, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
      )
      .bind(
        meta.id,
        meta.label,
        JSON.stringify(meta.groups),
        input.keyHash,
        meta.createdAt,
        meta.role,
        JSON.stringify(meta.scope),
        meta.expiresAt,
      )
      .run();
    return meta;
  }

  async listAccessKeys(): Promise<AccessKeyMeta[]> {
    await ensureSchema(this.db);
    const { results } = await this.db
      .prepare(`SELECT ${KEY_COLUMNS} FROM access_keys ORDER BY created_at, id`)
      .all<AccessKeyRow>();
    return results.map(toAccessKey);
  }

  async findAccessKey(keyHash: string): Promise<AccessKeyMeta | null> {
    await ensureSchema(this.db);
    // Read on every request, no cache: a revoked key fails on the next call.
    const row = await this.db
      .prepare(
        `SELECT ${KEY_COLUMNS} FROM access_keys WHERE key_hash = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)`,
      )
      .bind(keyHash, new Date().toISOString())
      .first<AccessKeyRow>();
    return row ? toAccessKey(row) : null;
  }

  async hasActiveOwnerKey(): Promise<boolean> {
    await ensureSchema(this.db);
    const row = await this.db
      .prepare(
        "SELECT 1 AS one FROM access_keys WHERE role = 'owner' AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?) LIMIT 1",
      )
      .bind(new Date().toISOString())
      .first();
    return row !== null;
  }

  async setOwnerWrap(
    id: string,
    version: number,
    wrap: OwnerWrap,
  ): Promise<boolean> {
    const object = await this.bucket.get(contentKey(id, version));
    if (object === null || object.customMetadata?.encrypted !== "1") {
      return false;
    }
    const envelope = JSON.parse(await object.text()) as Envelope;
    envelope.ownerWrap = wrap;
    await this.bucket.put(contentKey(id, version), JSON.stringify(envelope), {
      httpMetadata: object.httpMetadata,
      customMetadata: object.customMetadata,
    });
    return true;
  }

  async setContentKeyWrap(
    id: string,
    version: number,
    wrap: SealedContentKey,
  ): Promise<void> {
    await ensureSchema(this.db);
    await this.db
      .prepare(
        `INSERT INTO artifact_key_wraps (artifact_id, version, iv, wrapped_key, created_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(artifact_id, version)
         DO UPDATE SET iv = excluded.iv, wrapped_key = excluded.wrapped_key, created_at = excluded.created_at`,
      )
      .bind(id, version, wrap.iv, wrap.wrappedKey, new Date().toISOString())
      .run();
  }

  async getContentKeyWrap(
    id: string,
    version: number,
  ): Promise<SealedContentKey | null> {
    await ensureSchema(this.db);
    const row = await this.db
      .prepare(
        "SELECT iv, wrapped_key FROM artifact_key_wraps WHERE artifact_id = ? AND version = ?",
      )
      .bind(id, version)
      .first<{ iv: string; wrapped_key: string }>();
    if (row === null) return null;
    return { iv: row.iv, wrappedKey: row.wrapped_key };
  }

  async setOwnerPassword(
    id: string,
    version: number,
    copy: OwnerPassword,
  ): Promise<boolean> {
    await ensureSchema(this.db);
    const result = await this.db
      .prepare(
        "UPDATE artifacts SET owner_password = ? WHERE id = ? AND current_version = ? AND encrypted = 1",
      )
      .bind(JSON.stringify(copy), id, version)
      .run();
    return result.meta.changes > 0;
  }

  async revokeAccessKey(id: string): Promise<boolean> {
    await ensureSchema(this.db);
    const result = await this.db
      .prepare(
        "UPDATE access_keys SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
      )
      .bind(new Date().toISOString(), id)
      .run();
    return (result.meta.changes ?? 0) > 0;
  }

  async listComments(artifactId: string): Promise<CommentMeta[]> {
    await ensureSchema(this.db);
    // Cap at 100 to bound inlined HTML. Keep the *newest* window (DESC LIMIT),
    // then reverse so callers still see chronological oldest-first. ASC LIMIT
    // would freeze on the first 100 and hide every subsequent post.
    //
    // Tie-break on rowid, not id: created_at is only millisecond-precise, so a
    // same-millisecond burst ties on it, and id is random — which would make
    // both the order and which 100 survive the cap nondeterministic. rowid is
    // monotonic with insertion. Same fix the feedback poll took (#22).
    const { results } = await this.db
      .prepare(
        `SELECT id, artifact_id, author, body, anchor, done, created_at
         FROM comments WHERE artifact_id = ?
         ORDER BY created_at DESC, rowid DESC LIMIT 100`,
      )
      .bind(artifactId)
      .all<CommentRow>();
    return results.map(toComment).reverse();
  }

  async addComment(
    artifactId: string,
    input: CommentInput,
    deleteTokenHash: string | null = null,
  ): Promise<CommentMeta> {
    await ensureSchema(this.db);
    const id = generateId();
    const now = new Date().toISOString();
    const anchorJson = input.anchor ? JSON.stringify(input.anchor) : null;
    await this.db
      .prepare(
        `INSERT INTO comments (id, artifact_id, author, body, anchor, delete_token_hash, done, created_at)
         VALUES (?, ?, ?, ?, ?, ?, 0, ?)`,
      )
      .bind(
        id,
        artifactId,
        input.author,
        input.body,
        anchorJson,
        deleteTokenHash,
        now,
      )
      .run();
    return {
      id,
      artifactId,
      author: input.author,
      body: input.body,
      anchor: input.anchor,
      done: false,
      createdAt: now,
    };
  }

  // Delete authorization needs only the owning artifact and the stored token
  // hash; the hash never leaves the server and is never part of CommentMeta.
  async getComment(
    commentId: string,
  ): Promise<{ artifactId: string; deleteTokenHash: string | null } | null> {
    await ensureSchema(this.db);
    const row = await this.db
      .prepare(
        "SELECT artifact_id, delete_token_hash FROM comments WHERE id = ?",
      )
      .bind(commentId)
      .first<{ artifact_id: string; delete_token_hash: string | null }>();
    return row
      ? { artifactId: row.artifact_id, deleteTokenHash: row.delete_token_hash }
      : null;
  }

  /** Returns false if the comment row does not exist. */
  async setCommentDone(commentId: string, done: boolean): Promise<boolean> {
    await ensureSchema(this.db);
    const result = await this.db
      .prepare("UPDATE comments SET done = ? WHERE id = ?")
      .bind(done ? 1 : 0, commentId)
      .run();
    return (result.meta.changes ?? 0) > 0;
  }

  async deleteComment(commentId: string): Promise<void> {
    await ensureSchema(this.db);
    await this.db
      .prepare("DELETE FROM comments WHERE id = ?")
      .bind(commentId)
      .run();
  }

  // --- Handoff recordings (webcam+mic media + interaction events in R2) ---

  async listHandoffs(artifactId: string): Promise<HandoffMeta[]> {
    await ensureSchema(this.db);
    const { results } = await this.db
      .prepare(
        `SELECT id, artifact_id, version, duration_ms, media_type, media_size, events_size, has_video, has_audio, has_blur, author, created_at
         FROM handoffs WHERE artifact_id = ? ORDER BY created_at DESC LIMIT 100`,
      )
      .bind(artifactId)
      .all<HandoffRow>();
    return results.map(toHandoff);
  }

  async createHandoff(
    artifactId: string,
    input: HandoffCreateInput,
    media: { body: ReadableStream | string | ArrayBuffer | Blob; size: number },
    events: { json: string; size: number },
    deleteTokenHash: string | null,
  ): Promise<HandoffMeta> {
    await ensureSchema(this.db);
    // One handoff per artifact+version: derive a stable id from the
    // artifactId + version so a re-record of the same version UPSERTs the
    // same D1 row and overwrites the same R2 keys in place - no
    // list/delete/create window, no race, no orphaned media under a
    // discarded id. Concurrent POSTs for the same version converge on the
    // same id and the last COMMIT wins (INSERT ... ON CONFLICT DO UPDATE),
    // exactly one row survives. Different versions get distinct ids, so
    // their recordings coexist independently.
    const id = handoffIdFor(artifactId, input.version);
    const now = new Date().toISOString();
    const mediaKey = `handoff/${artifactId}/${id}/media`;
    const eventsKey = `handoff/${artifactId}/${id}/events`;
    // Write R2 (media + events) then D1. Any failure across the three writes
    // sweeps both R2 objects so a partial write (e.g. media put succeeds, events
    // put fails) never orphans the media under a D1-less id - the create()
    // channel-conflict cleanup pattern, extended to two objects. customMetadata
    // carries the media type so a direct R2 fetch still knows it without a join.
    try {
      await this.bucket.put(mediaKey, media.body, {
        customMetadata: {
          media_type: input.mediaType,
          artifact_id: artifactId,
        },
      });
      await this.bucket.put(eventsKey, events.json, {
        customMetadata: { artifact_id: artifactId },
      });
      await this.db
        .prepare(
          `INSERT INTO handoffs (id, artifact_id, version, duration_ms, media_type, media_size, events_size, has_video, has_audio, has_blur, author, delete_token_hash, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(id) DO UPDATE SET
             version = excluded.version,
             duration_ms = excluded.duration_ms,
             media_type = excluded.media_type,
             media_size = excluded.media_size,
             events_size = excluded.events_size,
             has_video = excluded.has_video,
             has_audio = excluded.has_audio,
             has_blur = excluded.has_blur,
             author = excluded.author,
             delete_token_hash = excluded.delete_token_hash,
             created_at = excluded.created_at`,
        )
        .bind(
          id,
          artifactId,
          input.version,
          input.durationMs,
          input.mediaType,
          media.size,
          events.size,
          input.hasVideo ? 1 : 0,
          input.hasAudio ? 1 : 0,
          input.hasBlur ? 1 : 0,
          input.author,
          deleteTokenHash,
          now,
        )
        .run();
    } catch (error) {
      await this.bucket.delete([mediaKey, eventsKey]).catch(() => {});
      throw error;
    }
    return {
      id,
      artifactId,
      version: input.version,
      durationMs: input.durationMs,
      mediaType: input.mediaType,
      mediaSize: media.size,
      eventsSize: events.size,
      hasVideo: input.hasVideo,
      hasAudio: input.hasAudio,
      hasBlur: input.hasBlur,
      author: input.author,
      createdAt: now,
    };
  }

  async getHandoff(
    artifactId: string,
    handoffId: string,
  ): Promise<HandoffMeta | null> {
    await ensureSchema(this.db);
    const row = await this.db
      .prepare(
        "SELECT id, artifact_id, version, duration_ms, media_type, media_size, events_size, has_video, has_audio, has_blur, author, created_at FROM handoffs WHERE id = ? AND artifact_id = ?",
      )
      .bind(handoffId, artifactId)
      .first<HandoffRow>();
    return row ? toHandoff(row) : null;
  }

  // delete_token_hash is server-only (never part of HandoffMeta), mirroring the
  // comment delete-token idiom: the route reads it to authorize a delete.
  async getHandoffAuth(
    artifactId: string,
    handoffId: string,
  ): Promise<{ deleteTokenHash: string | null } | null> {
    await ensureSchema(this.db);
    const row = await this.db
      .prepare(
        "SELECT delete_token_hash FROM handoffs WHERE id = ? AND artifact_id = ?",
      )
      .bind(handoffId, artifactId)
      .first<{ delete_token_hash: string | null }>();
    return row ? { deleteTokenHash: row.delete_token_hash } : null;
  }

  async getHandoffMedia(
    artifactId: string,
    handoffId: string,
  ): Promise<{ body: ReadableStream; mediaType: string } | null> {
    const meta = await this.getHandoff(artifactId, handoffId);
    if (meta === null) return null;
    const object = await this.bucket.get(
      `handoff/${artifactId}/${handoffId}/media`,
    );
    if (object === null) return null;
    return { body: object.body, mediaType: meta.mediaType };
  }

  async getHandoffEvents(
    artifactId: string,
    handoffId: string,
  ): Promise<string | null> {
    // Symmetric with getHandoffMedia: a deleted-but-not-swept events object
    // must never be served for a handoff whose D1 row is gone.
    const meta = await this.getHandoff(artifactId, handoffId);
    if (meta === null) return null;
    const object = await this.bucket.get(
      `handoff/${artifactId}/${handoffId}/events`,
    );
    if (object === null) return null;
    return object.text();
  }

  async deleteHandoff(artifactId: string, handoffId: string): Promise<void> {
    await ensureSchema(this.db);
    await this.bucket.delete([
      `handoff/${artifactId}/${handoffId}/media`,
      `handoff/${artifactId}/${handoffId}/events`,
    ]);
    await this.db
      .prepare("DELETE FROM handoffs WHERE id = ? AND artifact_id = ?")
      .bind(handoffId, artifactId)
      .run();
  }

  // --- Whole-document annotations (strokes + quote/point comments) ---

  async listAnnotations(artifactId: string): Promise<AnnotationRecord[]> {
    await ensureSchema(this.db);
    const { results } = await this.db
      .prepare(
        `SELECT id, artifact_id, kind, version, payload, created_at, updated_at
         FROM annotations
         WHERE artifact_id = ?
         ORDER BY created_at ASC, id ASC
         LIMIT 1000`,
      )
      .bind(artifactId)
      .all<AnnotationRow>();
    return results.map(toAnnotationRecord);
  }

  async countAnnotations(artifactId: string): Promise<number> {
    await ensureSchema(this.db);
    const row = await this.db
      .prepare(
        "SELECT COUNT(*) AS count FROM annotations WHERE artifact_id = ?",
      )
      .bind(artifactId)
      .first<{ count: number }>();
    return row?.count ?? 0;
  }

  async addAnnotation(
    artifactId: string,
    kind: AnnotationKind,
    version: number,
    payloadJson: string,
    deleteTokenHash: string | null,
  ): Promise<AnnotationRecord> {
    await ensureSchema(this.db);
    const id = generateId();
    const now = new Date().toISOString();
    await this.db
      .prepare(
        `INSERT INTO annotations (id, artifact_id, kind, version, payload, delete_token_hash, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        artifactId,
        kind,
        version,
        payloadJson,
        deleteTokenHash,
        now,
        now,
      )
      .run();
    return {
      id,
      artifactId,
      kind,
      version,
      payload: payloadJson,
      createdAt: now,
      updatedAt: now,
    };
  }

  async getAnnotationAuth(
    artifactId: string,
    annotationId: string,
  ): Promise<{
    id: string;
    kind: AnnotationKind;
    version: number;
    payload: string;
    deleteTokenHash: string | null;
    createdAt: string;
  } | null> {
    await ensureSchema(this.db);
    const row = await this.db
      .prepare(
        `SELECT id, kind, version, payload, delete_token_hash, created_at
         FROM annotations
         WHERE id = ? AND artifact_id = ?`,
      )
      .bind(annotationId, artifactId)
      .first<{
        id: string;
        kind: string;
        version: number;
        payload: string;
        delete_token_hash: string | null;
        created_at: string;
      }>();
    if (!row) return null;
    return {
      id: row.id,
      kind: row.kind === "stroke" ? "stroke" : "comment",
      version: row.version,
      payload: row.payload,
      deleteTokenHash: row.delete_token_hash,
      createdAt: row.created_at,
    };
  }

  async updateAnnotationPayload(
    artifactId: string,
    annotationId: string,
    payloadJson: string,
  ): Promise<AnnotationRecord | null> {
    await ensureSchema(this.db);
    const now = new Date().toISOString();
    const row = await this.db
      .prepare(
        `UPDATE annotations
         SET payload = ?, updated_at = ?
         WHERE id = ? AND artifact_id = ?
         RETURNING id, artifact_id, kind, version, payload, created_at, updated_at`,
      )
      .bind(payloadJson, now, annotationId, artifactId)
      .first<AnnotationRow>();
    return row ? toAnnotationRecord(row) : null;
  }

  async deleteAnnotation(
    artifactId: string,
    annotationId: string,
  ): Promise<boolean> {
    await ensureSchema(this.db);
    const result = await this.db
      .prepare("DELETE FROM annotations WHERE id = ? AND artifact_id = ?")
      .bind(annotationId, artifactId)
      .run();
    return (result.meta.changes ?? 0) > 0;
  }

  async deleteAnnotationsByIds(
    artifactId: string,
    annotationIds: string[],
  ): Promise<number> {
    if (annotationIds.length === 0) return 0;
    await ensureSchema(this.db);
    let deleted = 0;
    const stmt = this.db.prepare(
      "DELETE FROM annotations WHERE id = ? AND artifact_id = ?",
    );
    const results = await this.db.batch(
      annotationIds.map((id) => stmt.bind(id, artifactId)),
    );
    for (const r of results) {
      deleted += r.meta.changes ?? 0;
    }
    return deleted;
  }

  async clearAnnotations(artifactId: string): Promise<number> {
    await ensureSchema(this.db);
    const result = await this.db
      .prepare("DELETE FROM annotations WHERE artifact_id = ?")
      .bind(artifactId)
      .run();
    return result.meta.changes ?? 0;
  }
}

interface AnnotationRow {
  id: string;
  artifact_id: string;
  kind: string;
  version: number;
  payload: string;
  created_at: string;
  updated_at: string;
}

function toAnnotationRecord(row: AnnotationRow): AnnotationRecord {
  return {
    id: row.id,
    artifactId: row.artifact_id,
    kind: row.kind === "stroke" ? "stroke" : "comment",
    version: row.version,
    payload: row.payload,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

interface CommentRow {
  id: string;
  artifact_id: string;
  author: string | null;
  body: string;
  anchor: string | null;
  done: number | null;
  created_at: string;
}

function toComment(row: CommentRow): CommentMeta {
  return {
    id: row.id,
    artifactId: row.artifact_id,
    author: row.author,
    body: row.body,
    anchor: row.anchor ? (JSON.parse(row.anchor) as Anchor) : null,
    done: row.done === 1,
    createdAt: row.created_at,
  };
}

interface HandoffRow {
  id: string;
  artifact_id: string;
  version: number;
  duration_ms: number;
  media_type: string;
  media_size: number;
  events_size: number;
  has_video: number;
  has_audio: number;
  has_blur: number;
  author: string | null;
  created_at: string;
}

function toHandoff(row: HandoffRow): HandoffMeta {
  return {
    id: row.id,
    artifactId: row.artifact_id,
    version: row.version,
    durationMs: row.duration_ms,
    mediaType: row.media_type,
    mediaSize: row.media_size,
    eventsSize: row.events_size,
    hasVideo: row.has_video === 1,
    hasAudio: row.has_audio === 1,
    hasBlur: row.has_blur === 1,
    author: row.author,
    createdAt: row.created_at,
  };
}
