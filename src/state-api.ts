// Server-stored page state: shared JSON docs per page, read and written by the
// page through oa.db (the frame shim in wrap.ts asks the host page over
// postMessage; the host calls these routes). Off unless the page opts in with
// state: "owner" | "keys" | "public" on publish. Password pages never get
// state: the server only holds their ciphertext.
//
// GET    /api/artifacts/:id/state?prefix=&since=   { docs, cursor }
// GET    /api/artifacts/:id/state/:key             { doc } (doc null if absent)
// PUT    /api/artifacts/:id/state/:key             { value, ifVersion? } -> { doc }
// DELETE /api/artifacts/:id/state/:key?ifVersion=n  { ok }
// 409 { error, current } when ifVersion does not match.
import type { Context } from "hono";
import { Hono } from "hono";
import type { AppContext } from "./api";
import { bearerToken, storeFrom } from "./api";
import { canViewWithKey, keyGrant } from "./keys";
import { ensureScratchpad, SCRATCHPAD_ID } from "./sketchpad";
import type { ArtifactRecord, StateMode } from "./store";
import { sha256Hex, timingSafeEqual } from "./tokens";

export const MAX_STATE_VALUE_BYTES = 64 * 1024;
export const MAX_STATE_DOCS = 500;
const KEY_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;
const KEY_ERROR = "key must be 1-128 characters of A-Z a-z 0-9 . _ : -";
const STATE_MODES = new Set(["owner", "keys", "public"]);

// The publish body's optional `state`: undefined keeps the page's mode,
// "off" or null turns state off.
export function parseStateMode(
  raw: unknown,
): { ok: true; value: StateMode | null | undefined } | { ok: false } {
  if (raw === undefined) return { ok: true, value: undefined };
  if (raw === null || raw === "off") return { ok: true, value: null };
  if (typeof raw === "string" && STATE_MODES.has(raw)) {
    return { ok: true, value: raw as StateMode };
  }
  return { ok: false };
}

export const STATE_MODE_ERROR =
  'state must be "owner", "keys", "public" or "off"';
export const STATE_PASSWORD_ERROR =
  "state is not available on password pages: the server only holds their ciphertext";

const NO_STORE = { "cache-control": "private, no-store" };

// The page's write token or channel token, or the owner key.
async function isOwner(c: Context<AppContext>, record: ArtifactRecord) {
  const token = bearerToken(c);
  if (token !== null) {
    const hash = await sha256Hex(token);
    if (timingSafeEqual(hash, record.tokenHash)) return true;
    if (
      record.channelHash !== null &&
      timingSafeEqual(hash, record.channelHash)
    )
      return true;
  }
  return c.get("authorizer").canManage(c, record);
}

type Access =
  | { ok: true; record: ArtifactRecord; owner: boolean; write: boolean }
  | { ok: false; response: Response };

async function access(c: Context<AppContext>): Promise<Access> {
  const notFound = {
    ok: false as const,
    response: c.json({ error: "state not found" }, 404, NO_STORE),
  };
  const id = c.req.param("id") ?? "";
  if (id === SCRATCHPAD_ID) {
    await ensureScratchpad(c);
  }
  const record = await storeFrom(c).get(id);
  if (record === null || record.stateMode === null || record.encrypted) {
    return notFound;
  }
  const owner = await isOwner(c, record);
  if (!owner && !(await c.get("authorizer").authorizeView(c, record))) {
    return notFound;
  }
  let write = owner || record.stateMode === "public";
  if (!write && record.stateMode === "keys") {
    write = canViewWithKey(await keyGrant(c), record);
  }
  return { ok: true, record, owner, write };
}

async function writeGate(
  c: Context<AppContext>,
  found: Extract<Access, { ok: true }>,
): Promise<Response | null> {
  if (!found.write) {
    return c.json(
      { error: "you may read this page's state, not write it" },
      403,
      NO_STORE,
    );
  }
  const limiter = c.env.STATE_LIMITER;
  if (!found.owner && limiter) {
    const ip = c.req.header("cf-connecting-ip") ?? "unknown";
    if (!(await limiter.limit({ key: ip })).success) {
      return c.json({ error: "too many writes; wait a minute" }, 429, NO_STORE);
    }
  }
  return null;
}

function parseIfVersion(raw: unknown): number | null | "bad" {
  if (raw === undefined || raw === null || raw === "") return null;
  const n = typeof raw === "string" && /^\d+$/.test(raw) ? Number(raw) : raw;
  return typeof n === "number" && Number.isSafeInteger(n) && n >= 0 ? n : "bad";
}

export const stateApi = new Hono<AppContext>();

stateApi.get("/artifacts/:id/state", async (c) => {
  const found = await access(c);
  if (!found.ok) return found.response;
  const prefix = c.req.query("prefix") ?? "";
  const since = c.req.query("since");
  const docs = await storeFrom(c).listState(found.record.id, {
    prefix,
    since,
  });
  // The next poll's since: the newest write seen. Docs written at that same
  // instant come back again; the viewer drops them by version.
  const cursor = docs.reduce(
    (max, doc) => (doc.updatedAt > max ? doc.updatedAt : max),
    since && since !== "~" ? since : "",
  );
  return c.json({ docs, cursor }, 200, NO_STORE);
});

stateApi.get("/artifacts/:id/state/:key", async (c) => {
  const found = await access(c);
  if (!found.ok) return found.response;
  const key = c.req.param("key");
  if (!KEY_PATTERN.test(key))
    return c.json({ error: KEY_ERROR }, 400, NO_STORE);
  const doc = await storeFrom(c).getState(found.record.id, key);
  return c.json({ doc }, 200, NO_STORE);
});

stateApi.put("/artifacts/:id/state/:key", async (c) => {
  const found = await access(c);
  if (!found.ok) return found.response;
  const key = c.req.param("key");
  if (!KEY_PATTERN.test(key))
    return c.json({ error: KEY_ERROR }, 400, NO_STORE);
  const declared = Number(c.req.header("content-length") ?? "0");
  if (declared > MAX_STATE_VALUE_BYTES + 1024) {
    return c.json({ error: "value too large (max 64 KiB)" }, 413, NO_STORE);
  }
  const denied = await writeGate(c, found);
  if (denied) return denied;
  let body: Record<string, unknown>;
  try {
    body = await c.req.json<Record<string, unknown>>();
  } catch {
    return c.json({ error: "request body must be JSON" }, 400, NO_STORE);
  }
  if (body === null || typeof body !== "object" || !("value" in body)) {
    return c.json({ error: "value is required" }, 400, NO_STORE);
  }
  const valueJson = JSON.stringify(body.value);
  if (new TextEncoder().encode(valueJson).length > MAX_STATE_VALUE_BYTES) {
    return c.json({ error: "value too large (max 64 KiB)" }, 413, NO_STORE);
  }
  const ifVersion = parseIfVersion(body.ifVersion);
  if (ifVersion === "bad") {
    return c.json(
      { error: "ifVersion must be a whole number >= 0" },
      400,
      NO_STORE,
    );
  }
  const result = await storeFrom(c).putState(
    found.record.id,
    key,
    valueJson,
    ifVersion,
    MAX_STATE_DOCS,
  );
  if (result.ok) return c.json({ doc: result.doc }, 200, NO_STORE);
  if (result.reason === "full") {
    return c.json(
      { error: `this page already has ${MAX_STATE_DOCS} state docs` },
      413,
      NO_STORE,
    );
  }
  return c.json(
    { error: "version conflict", current: result.current },
    409,
    NO_STORE,
  );
});

stateApi.delete("/artifacts/:id/state/:key", async (c) => {
  const found = await access(c);
  if (!found.ok) return found.response;
  const key = c.req.param("key");
  if (!KEY_PATTERN.test(key))
    return c.json({ error: KEY_ERROR }, 400, NO_STORE);
  const denied = await writeGate(c, found);
  if (denied) return denied;
  const ifVersion = parseIfVersion(c.req.query("ifVersion"));
  if (ifVersion === "bad") {
    return c.json(
      { error: "ifVersion must be a whole number >= 0" },
      400,
      NO_STORE,
    );
  }
  const result = await storeFrom(c).deleteState(
    found.record.id,
    key,
    ifVersion,
  );
  if (result.ok) return c.json({ ok: true }, 200, NO_STORE);
  return c.json(
    { error: "version conflict", current: result.current },
    409,
    NO_STORE,
  );
});
