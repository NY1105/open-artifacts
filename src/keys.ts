// Access keys ("always-on master keys", TS-1564).
//
// A key is a random string held by a person (saved in their browser's
// localStorage on the viewer page, or in a CLI env/file). It travels ONLY in
// the X-OA-Key request header; this module never reads it from a URL, query,
// cookie or body, and never logs or echoes it.
//
// Every key is one row in D1 access_keys: SHA-256 hash, role, scope, label,
// created, expires, revoked.
// - Owner key (role "owner"): opens every page, may change a page's
//   visibility/group, manages keys. Bootstrap: the Worker secret
//   OWNER_KEY_SHA256 is the owner key until an active owner record exists;
//   after that the secret is refused.
// - Viewer key (role "viewer"): opens the pages in its scope: { groups }
//   ("org" pages of those groups), { pages } (those ids) or { all } (every
//   page except "private" ones).
// - "admin" and "editor" are refused until their powers are defined.
//
// Pages with visibility "public" behave exactly as before (link = access).
// Password pages: the server only holds ciphertext. The owner's browser opens
// them with the envelope's ownerWrap (see wrap.ts); nobody else's can.
import type { Context, MiddlewareHandler } from "hono";
import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";
import type { AppContext } from "./api";
import { artifactUrl, parseVersionParam, storeFrom } from "./api";
import type { Authorizer } from "./authorizer";
import { GROUP_PATTERN, validateVisibility } from "./authorizer";
import { unsealContentKey } from "./key-wrap";
import { SCRATCHPAD_ID } from "./sketchpad";
import type { AccessKeyMeta, KeyScope } from "./store";
import { sha256Hex, timingSafeEqual } from "./tokens";

export const KEY_HEADER = "x-oa-key";

export type KeyGrant =
  | { kind: "none" }
  | { kind: "owner"; key: AccessKeyMeta | null }
  | { kind: "viewer"; key: AccessKeyMeta }
  | { kind: "invalid" }
  | { kind: "limited" };

type KeyEnv = {
  OWNER_KEY_SHA256?: string;
  KEY_LIMITER?: {
    limit(options: { key: string }): Promise<{ success: boolean }>;
  };
};

// The owner key is never the header. Browsers and the CLI send its header
// key: "oah_" + base64url(HKDF-SHA256(owner key, salt "open-artifacts",
// info "oa-owner-header-v1", 256 bits)); an owner record stores the SHA-256
// of that. The wrap key (ownerWrap) uses info "oa-owner-wrap-v1", so a
// captured header or log line cannot open a password page. Only the
// OWNER_KEY_SHA256 secret (before "keys owner-migrate") is matched against
// the raw owner key.
export async function ownerHeaderKey(ownerKey: string): Promise<string> {
  const te = new TextEncoder();
  const ikm = await crypto.subtle.importKey(
    "raw",
    te.encode(ownerKey),
    "HKDF",
    false,
    ["deriveBits"],
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: te.encode("open-artifacts"),
      info: te.encode("oa-owner-header-v1"),
    },
    ikm,
    256,
  );
  const b64 = btoa(String.fromCharCode(...new Uint8Array(bits)));
  return `oah_${b64.replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "")}`;
}

// One lookup per request: the authorizer is asked several times per page view.
const grants = new WeakMap<Request, Promise<KeyGrant>>();

export function keyGrant(c: Context<AppContext>): Promise<KeyGrant> {
  const cached = grants.get(c.req.raw);
  if (cached) return cached;
  const pending = resolveGrant(c);
  grants.set(c.req.raw, pending);
  return pending;
}

async function resolveGrant(c: Context<AppContext>): Promise<KeyGrant> {
  const presented = c.req.header(KEY_HEADER)?.trim() ?? "";
  if (presented === "") return { kind: "none" };
  const env = c.env as KeyEnv;
  if (presented.length <= 200) {
    const hash = await sha256Hex(presented);
    const store = storeFrom(c);
    const key = await store.findAccessKey(hash);
    if (key !== null) {
      return key.role === "owner"
        ? { kind: "owner", key }
        : { kind: "viewer", key };
    }
    const owner = env.OWNER_KEY_SHA256?.trim().toLowerCase() ?? "";
    if (
      owner !== "" &&
      timingSafeEqual(hash, owner) &&
      !(await store.hasActiveOwnerKey())
    ) {
      return { kind: "owner", key: null };
    }
  }
  // Only wrong keys count toward the limit; right keys never wait.
  if (env.KEY_LIMITER) {
    const ip = c.req.header("cf-connecting-ip") ?? "unknown";
    const { success } = await env.KEY_LIMITER.limit({ key: ip });
    if (!success) return { kind: "limited" };
  }
  return { kind: "invalid" };
}

// authorizeCreate can only return a grant or null, so a bad visibility/group
// in the create body is reported by throwing a JSON 400 like other API errors.
const badRequest = (error: string) =>
  new HTTPException(400, { res: Response.json({ error }, { status: 400 }) });

export function canViewWithKey(
  grant: KeyGrant,
  record: { id: string; visibility: string; orgId: string | null },
): boolean {
  if (grant.kind === "owner") return true;
  if (grant.kind !== "viewer") return false;
  const scope = grant.key.scope;
  if ("all" in scope) return record.visibility !== "private";
  if ("pages" in scope) {
    return record.visibility !== "private" && scope.pages.includes(record.id);
  }
  return (
    record.visibility !== "private" &&
    record.orgId !== null &&
    scope.groups.includes(record.orgId)
  );
}

// Mounted before every route. For a request that carries a key:
// - answers 429 when the address sent too many wrong keys;
// - marks the answer "private, no-store". Gated content is only ever served
//   to a request with a key, so this covers every route that can serve it
//   (/raw, /frame, metadata, comments, /og, the list, ...), not a list.
export const keyRateLimit: MiddlewareHandler<AppContext> = async (c, next) => {
  if (c.req.header(KEY_HEADER) === undefined) return next();
  if ((await keyGrant(c)).kind === "limited") {
    return c.json({ error: "too many wrong keys; wait a minute" }, 429, {
      "cache-control": "private, no-store",
    });
  }
  await next();
  // A 101 carries a WebSocket that copying the Response would drop (same rule
  // as the robots middleware in app.ts); it holds no cacheable content.
  if (c.res.status === 101) return;
  // A fresh Response: some answers (assets, R2) have immutable headers.
  c.res = new Response(c.res.body, c.res);
  c.res.headers.set("cache-control", "private, no-store");
};

// Wraps the deploy's authorizer. Public pages and every write path keep the
// base behaviour; "org" and "private" pages need a key.
export function keyAuthorizer(base: Authorizer): Authorizer {
  return {
    async authorizeCreate(c) {
      const grant = await base.authorizeCreate(c);
      if (grant === null) return null;
      const body = (await c.req.json().catch(() => ({}))) as Record<
        string,
        unknown
      >;
      const visibility =
        body.visibility === undefined || body.visibility === null
          ? grant.visibility
          : validateVisibility(body.visibility);
      if (visibility === null) {
        throw badRequest("visibility must be private, org, or public");
      }
      const orgId =
        body.orgId === undefined || body.orgId === null
          ? grant.orgId
          : body.orgId;
      if (
        orgId !== null &&
        (typeof orgId !== "string" || !GROUP_PATTERN.test(orgId))
      ) {
        throw badRequest(
          "orgId must be a group name: a-z, 0-9 and -, at most 40",
        );
      }
      if (visibility === "org" && orgId === null) {
        throw badRequest('visibility "org" needs orgId');
      }
      return { ...grant, visibility, orgId };
    },

    async authorizeView(c, record, version) {
      if (record.visibility === "public") {
        return base.authorizeView(c, record, version);
      }
      return canViewWithKey(await keyGrant(c as Context<AppContext>), record);
    },

    authorizeWrite(c, record) {
      return base.authorizeWrite(c, record);
    },

    async canManage(c, record) {
      if ((await keyGrant(c as Context<AppContext>)).kind === "owner")
        return true;
      return base.canManage(c, record);
    },
  };
}

// /api/key (who am I) and the owner-only /api/keys admin routes.
export const keysApi = new Hono<AppContext>();

export const DIRECTORY_CAP = 1000;

// GET /api/artifacts: the artifact list. Only for a valid key: the owner sees every page, a
// viewer key sees the "org" pages of its groups. Public pages are unlisted
// links, so they are never listed for a viewer key or without a key.
keysApi.get("/artifacts", async (c) => {
  const grant = await keyGrant(c);
  if (grant.kind !== "owner" && grant.kind !== "viewer") {
    return c.json({ error: "a valid key is required" }, 401);
  }
  // ponytail: one query, capped; add paging when an instance outgrows it.
  // One extra row tells whether the list was cut, and the page says so.
  const records = await storeFrom(c).listArtifacts(DIRECTORY_CAP + 1);
  const cut = records.length > DIRECTORY_CAP;
  const artifacts = records
    .slice(0, DIRECTORY_CAP)
    .filter(
      (record) => record.id !== SCRATCHPAD_ID && canViewWithKey(grant, record),
    )
    .map((record) => ({
      id: record.id,
      number: record.number,
      url: artifactUrl(c, record.id),
      title: record.title,
      description: record.description,
      favicon: record.favicon,
      updatedAt: record.updatedAt,
      protected: record.encrypted,
      visibility: record.visibility,
      group: record.orgId,
      // Owner key only: the owner's copy of the password (ciphertext, opened
      // in the owner's browser), null when none was saved. Viewer keys never
      // get the field.
      ...(grant.kind === "owner" && record.encrypted
        ? { ownerPassword: record.ownerPassword }
        : {}),
    }));
  const keyMeta =
    grant.kind === "viewer"
      ? {
          label: grant.key.label,
          scope: grant.key.scope,
          groups: grant.key.groups,
          expiresAt: grant.key.expiresAt,
        }
      : {
          label: grant.key?.label ?? "Owner",
          scope: { all: true } as KeyScope,
          groups: [] as string[],
          expiresAt: null as string | null,
        };
  return c.json({
    artifacts,
    cut,
    cap: DIRECTORY_CAP,
    role: grant.kind,
    key: keyMeta,
  });
});

// GET /api/artifacts/:id/key: unseal the page's AES-256 content key for an
// authorized owner or scoped teammate key (group / page / all). Never caches,
// never leaks private pages, and immediately rejects revoked or out-of-scope keys.
keysApi.get("/artifacts/:id/key", async (c) => {
  const noStore = { "cache-control": "private, no-store" };
  const grant = await keyGrant(c);
  if (grant.kind === "limited") {
    return c.json(
      { error: "too many wrong keys; wait a minute" },
      429,
      noStore,
    );
  }
  if (grant.kind !== "owner" && grant.kind !== "viewer") {
    return c.json({ error: "a valid key is required" }, 401, noStore);
  }
  const store = storeFrom(c);
  const record = await store.get(c.req.param("id"));
  if (record === null) {
    return c.json({ error: "artifact not found" }, 404, noStore);
  }
  if (grant.kind === "viewer" && !canViewWithKey(grant, record)) {
    if (record.visibility === "private") {
      return c.json({ error: "artifact not found" }, 404, noStore);
    }
    return c.json(
      { error: "this key does not have access to this page" },
      403,
      noStore,
    );
  }
  const version = parseVersionParam(c.req.query("v"), record.currentVersion);
  if (typeof version !== "number") {
    return c.json({ error: version.error }, version.status, noStore);
  }
  const content = await store.getContent(record.id, version);
  if (content === null || content.encrypted === null) {
    return c.json(
      { error: "this version is not password-protected" },
      404,
      noStore,
    );
  }
  const sealed = await store.getContentKeyWrap(record.id, version);
  if (sealed === null) {
    return c.json(
      { error: "team key unlock is not enabled for this version" },
      404,
      noStore,
    );
  }
  const secret = c.env.CONTENT_KEY_WRAP_SECRET?.trim() ?? "";
  if (secret === "") {
    return c.json(
      { error: "team key unlock is not configured on this server" },
      503,
      noStore,
    );
  }
  try {
    const key = await unsealContentKey(
      secret,
      record.id,
      version,
      content.encrypted.salt,
      sealed,
    );
    return c.json({ key, version }, 200, noStore);
  } catch {
    return c.json(
      { error: "could not unwrap content key for this version" },
      500,
      noStore,
    );
  }
});

keysApi.get("/key", async (c) => {
  const grant = await keyGrant(c);
  if (grant.kind === "owner") return c.json({ role: "owner" });
  if (grant.kind === "viewer") {
    return c.json({
      role: "viewer",
      groups: grant.key.groups,
      scope: grant.key.scope,
      label: grant.key.label,
      expiresAt: grant.key.expiresAt,
    });
  }
  return c.json({ error: "no valid key" }, 401);
});

async function ownerOnly(c: Context<AppContext>): Promise<Response | null> {
  const grant = await keyGrant(c);
  if (grant.kind === "owner") return null;
  if (grant.kind === "none")
    return c.json({ error: "owner key required" }, 401);
  return c.json({ error: "owner key required" }, 403);
}

keysApi.get("/keys", async (c) => {
  const denied = await ownerOnly(c);
  if (denied) return denied;
  return c.json({ keys: await storeFrom(c).listAccessKeys() });
});

keysApi.post("/keys", async (c) => {
  const denied = await ownerOnly(c);
  if (denied) return denied;
  let body: Record<string, unknown>;
  try {
    body = await c.req.json<Record<string, unknown>>();
  } catch {
    return c.json({ error: "request body must be JSON" }, 400);
  }
  const { label, keyHash } = body;
  const role = body.role ?? "viewer";
  if (role === "admin" || role === "editor") {
    return c.json({ error: `role "${role}" is not supported yet` }, 400);
  }
  if (role !== "owner" && role !== "viewer") {
    return c.json({ error: "role must be owner or viewer" }, 400);
  }
  if (typeof label !== "string" || label.trim() === "" || label.length > 80) {
    return c.json({ error: "label must be 1-80 characters" }, 400);
  }
  // Older CLIs send { groups }; it means scope { groups }.
  const rawScope =
    role === "owner"
      ? { all: true }
      : (body.scope ??
        (body.groups === undefined ? undefined : { groups: body.groups }));
  const scope = validateScope(rawScope);
  if (typeof scope === "string") return c.json({ error: scope }, 400);
  if (typeof keyHash !== "string" || !/^[0-9a-f]{64}$/.test(keyHash)) {
    return c.json({ error: "keyHash must be a lowercase SHA-256 hex" }, 400);
  }
  if (role === "owner") {
    // An owner key never expires: an expiring owner record would bring the
    // OWNER_KEY_SHA256 secret back the moment it ran out.
    if (body.expiresAt !== undefined && body.expiresAt !== null) {
      return c.json({ error: "an owner key cannot expire" }, 400);
    }
    // While the secret is the only owner, the first owner record must be the
    // same owner key (its header key), else the owner is locked out and every
    // ownerWrap made with that key stops opening. "keys owner-migrate" does it.
    const grant = await keyGrant(c);
    if (grant.kind === "owner" && grant.key === null) {
      const presented = c.req.header(KEY_HEADER)?.trim() ?? "";
      const expected = await sha256Hex(await ownerHeaderKey(presented));
      if (keyHash !== expected) {
        return c.json(
          {
            error:
              "the first owner record must be the current owner key: run keys owner-migrate",
          },
          400,
        );
      }
    }
  }
  let expiresAt: string | null = null;
  if (body.expiresAt !== undefined && body.expiresAt !== null) {
    const when =
      typeof body.expiresAt === "string" ? Date.parse(body.expiresAt) : NaN;
    if (!Number.isFinite(when) || when <= Date.now()) {
      return c.json({ error: "expiresAt must be a future ISO date" }, 400);
    }
    expiresAt = new Date(when).toISOString();
  }
  try {
    const key = await storeFrom(c).addAccessKey({
      label: label.trim(),
      role,
      scope,
      keyHash,
      expiresAt,
    });
    return c.json(key, 201);
  } catch {
    return c.json({ error: "that key is already registered" }, 409);
  }
});

const PAGE_ID = /^[A-Za-z0-9_-]{1,64}$/;

// Returns the scope, or an error message.
function validateScope(raw: unknown): KeyScope | string {
  const scope = (raw ?? {}) as Record<string, unknown>;
  const keys = Object.keys(scope);
  if (keys.length === 1 && scope.all === true) return { all: true };
  const list = (name: string, pattern: RegExp, max: number) => {
    const value = scope[name];
    return Array.isArray(value) &&
      value.length > 0 &&
      value.length <= max &&
      value.every((v) => typeof v === "string" && pattern.test(v))
      ? [...new Set(value as string[])]
      : null;
  };
  if (keys.length === 1 && keys[0] === "groups") {
    const groups = list("groups", GROUP_PATTERN, 20);
    return groups
      ? { groups }
      : "groups must be 1-20 names: a-z, 0-9 and -, at most 40";
  }
  if (keys.length === 1 && keys[0] === "pages") {
    const pages = list("pages", PAGE_ID, 200);
    return pages ? { pages } : "scope.pages must be 1-200 page ids";
  }
  return 'scope must be {"all":true}, {"groups":[...]} or {"pages":[...]}';
}

keysApi.delete("/keys/:id", async (c) => {
  const denied = await ownerOnly(c);
  if (denied) return denied;
  // Revoking the last owner record would bring the OWNER_KEY_SHA256 secret
  // (the raw owner key) back. Add another owner key first.
  const id = c.req.param("id");
  const now = new Date().toISOString();
  const owners = (await storeFrom(c).listAccessKeys()).filter(
    (k) =>
      k.role === "owner" &&
      k.revokedAt === null &&
      (k.expiresAt === null || k.expiresAt > now),
  );
  if (owners.length === 1 && owners[0].id === id) {
    return c.json(
      { error: "this is the last owner key; add another owner key first" },
      400,
    );
  }
  const revoked = await storeFrom(c).revokeAccessKey(id);
  return revoked
    ? c.json({ ok: true })
    : c.json({ error: "key not found or already revoked" }, 404);
});
