// Access keys ("always-on master keys", TS-1564).
//
// A key is a random string held by a person (saved in their browser's
// localStorage on the viewer page, or in a CLI env/file). It travels ONLY in
// the X-OA-Key request header; this module never reads it from a URL, query,
// cookie or body, and never logs or echoes it.
//
// - Owner key: its SHA-256 is the Worker secret OWNER_KEY_SHA256. Opens every
//   page, may change a page's visibility/group, and manages viewer keys.
// - Viewer key: its SHA-256 is a row in D1 access_keys with a list of groups.
//   Opens pages with visibility "org" whose org_id is one of those groups.
//
// Pages with visibility "public" behave exactly as before (link = access).
// Password pages are untouched: the server only holds ciphertext, so a key
// can fetch the envelope but never the plaintext.
import type { Context, MiddlewareHandler } from "hono";
import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";
import type { AppContext } from "./api";
import { artifactUrl, storeFrom } from "./api";
import type { Authorizer } from "./authorizer";
import { GROUP_PATTERN, validateVisibility } from "./authorizer";
import type { AccessKeyMeta } from "./store";
import { sha256Hex, timingSafeEqual } from "./tokens";

export const KEY_HEADER = "x-oa-key";

export type KeyGrant =
  | { kind: "none" }
  | { kind: "owner" }
  | { kind: "viewer"; key: AccessKeyMeta }
  | { kind: "invalid" }
  | { kind: "limited" };

type KeyEnv = {
  OWNER_KEY_SHA256?: string;
  KEY_LIMITER?: {
    limit(options: { key: string }): Promise<{ success: boolean }>;
  };
};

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
    const owner = env.OWNER_KEY_SHA256?.trim().toLowerCase() ?? "";
    if (owner !== "" && timingSafeEqual(hash, owner)) return { kind: "owner" };
    const key = await storeFrom(c).findAccessKey(hash);
    if (key !== null) return { kind: "viewer", key };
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
  record: { visibility: string; orgId: string | null },
): boolean {
  if (grant.kind === "owner") return true;
  if (grant.kind !== "viewer") return false;
  return (
    record.visibility === "org" &&
    record.orgId !== null &&
    grant.key.groups.includes(record.orgId)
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
    .filter((record) => canViewWithKey(grant, record))
    .map((record) => ({
      id: record.id,
      url: artifactUrl(c, record.id),
      title: record.title,
      description: record.description,
      favicon: record.favicon,
      updatedAt: record.updatedAt,
      protected: record.encrypted,
      visibility: record.visibility,
      group: record.orgId,
    }));
  return c.json({ artifacts, cut, cap: DIRECTORY_CAP });
});

keysApi.get("/key", async (c) => {
  const grant = await keyGrant(c);
  if (grant.kind === "owner") return c.json({ role: "owner" });
  if (grant.kind === "viewer") {
    return c.json({
      role: "viewer",
      groups: grant.key.groups,
      label: grant.key.label,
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
  const { label, groups, keyHash } = body;
  if (typeof label !== "string" || label.trim() === "" || label.length > 80) {
    return c.json({ error: "label must be 1-80 characters" }, 400);
  }
  if (
    !Array.isArray(groups) ||
    groups.length === 0 ||
    groups.length > 20 ||
    !groups.every((g) => typeof g === "string" && GROUP_PATTERN.test(g))
  ) {
    return c.json(
      { error: "groups must be 1-20 names: a-z, 0-9 and -, at most 40" },
      400,
    );
  }
  if (typeof keyHash !== "string" || !/^[0-9a-f]{64}$/.test(keyHash)) {
    return c.json({ error: "keyHash must be a lowercase SHA-256 hex" }, 400);
  }
  try {
    const key = await storeFrom(c).addAccessKey({
      label: label.trim(),
      groups: [...new Set(groups as string[])],
      keyHash,
    });
    return c.json(key, 201);
  } catch {
    return c.json({ error: "that key is already registered" }, 409);
  }
});

keysApi.delete("/keys/:id", async (c) => {
  const denied = await ownerOnly(c);
  if (denied) return denied;
  const revoked = await storeFrom(c).revokeAccessKey(c.req.param("id"));
  return revoked
    ? c.json({ ok: true })
    : c.json({ error: "key not found or already revoked" }, 404);
});
