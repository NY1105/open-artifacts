// Whole-document annotations API: freehand ink strokes and quote/point comments.
//
// GET    /api/artifacts/:id/annotations          { artifactId, title, version, updatedAt, comments, strokes, drawingSvg }
// POST   /api/artifacts/:id/annotations          single item or { items: [...] } -> 201
// PATCH  /api/artifacts/:id/annotations/:annId   edit comment text -> 200
// DELETE /api/artifacts/:id/annotations/:annId   delete one stroke/comment -> 200
// DELETE /api/artifacts/:id/annotations          clear all (owner) or token-authorized batch -> 200
import type { Context } from "hono";
import { Hono } from "hono";
import type { AppContext } from "./api";
import { bearerToken, parseVersionParam, storeFrom } from "./api";
import {
  BLANK_DOC_STATE_KEY,
  ensureScratchpad,
  SCRATCHPAD_ID,
} from "./sketchpad";
import type { AnnotationRecord, ArtifactRecord } from "./store";
import { RIBBON_EDGE, strokeRibbonD } from "./stroke-geometry";
import { generateWriteToken, sha256Hex, timingSafeEqual } from "./tokens";
import { escapeHtml } from "./wrap";

export const MAX_ANNOTATION_BODY_BYTES = 256 * 1024;
export const MAX_ANNOTATIONS_PER_ARTIFACT = 500;
export const MAX_BATCH_ITEMS = 50;
export const MAX_STROKE_POINTS = 2000;
export const MAX_COMMENT_TEXT_BYTES = 8000;
export const MAX_QUOTE_BYTES = 2000;
const MAX_CONTEXT_BYTES = 160;
const MAX_SECTION_CHARS = 240;
const MAX_AUTHOR_CHARS = 200;
const MIN_COORD = -10_000;
const MAX_COORD = 200_000;
const HEX_COLOR_RE = /^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$/;

const NO_STORE = { "cache-control": "private, no-store" };
const encoder = new TextEncoder();

export interface StrokePoint {
  x: number;
  y: number;
  // Optional stylus pressure, 0..1. Present on every point of a pressure
  // stroke and absent on fixed-width strokes.
  p?: number;
}

export interface StrokeBBox {
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface StrokePayload {
  color: string;
  width: number;
  points: StrokePoint[];
  bbox: StrokeBBox;
  section: string;
  docWidth: number;
  docHeight: number;
}

export interface CommentPayload {
  quote: string;
  prefix: string;
  suffix: string;
  text: string;
  author: string | null;
  section: string;
  x: number;
  y: number;
  docWidth: number;
  docHeight: number;
}

export interface AnnotationStroke extends StrokePayload {
  id: string;
  artifactId: string;
  kind: "stroke";
  version: number;
  createdAt: string;
  updatedAt: string;
}

export interface AnnotationComment extends CommentPayload {
  id: string;
  artifactId: string;
  kind: "comment";
  version: number;
  createdAt: string;
  updatedAt: string;
}

export type AnnotationItem = AnnotationStroke | AnnotationComment;

type ParsedItem =
  | { kind: "stroke"; version: number; payload: StrokePayload }
  | { kind: "comment"; version: number; payload: CommentPayload };

type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; status: 400 | 413; error: string };

function byteLength(text: string): number {
  return encoder.encode(text).length;
}

function round1(n: number): number {
  return Math.round(n * 10) / 10;
}

function isCoord(v: unknown): v is number {
  return (
    typeof v === "number" &&
    Number.isFinite(v) &&
    v >= MIN_COORD &&
    v <= MAX_COORD
  );
}

function isPositiveDim(v: unknown): v is number {
  return (
    typeof v === "number" && Number.isFinite(v) && v >= 1 && v <= MAX_COORD
  );
}

function cleanText(raw: unknown, maxChars: number): string {
  if (typeof raw !== "string") return "";
  return raw.replace(/\s+/g, " ").trim().slice(0, maxChars);
}

function validateStroke(
  raw: Record<string, unknown>,
  defaultVersion: number,
): ValidationResult<ParsedItem> {
  const colorRaw = raw.color === undefined ? "#ef4444" : raw.color;
  if (typeof colorRaw !== "string" || !HEX_COLOR_RE.test(colorRaw.trim())) {
    return {
      ok: false,
      status: 400,
      error: "stroke color must be a hex color (#rgb, #rrggbb, or #rrggbbaa)",
    };
  }
  const color = colorRaw.trim();

  const widthRaw = raw.width === undefined ? 3 : raw.width;
  if (
    typeof widthRaw !== "number" ||
    !Number.isFinite(widthRaw) ||
    widthRaw < 1 ||
    widthRaw > 24
  ) {
    return {
      ok: false,
      status: 400,
      error: "stroke width must be a number between 1 and 24",
    };
  }
  const width = round1(widthRaw);

  if (!Array.isArray(raw.points) || raw.points.length === 0) {
    return {
      ok: false,
      status: 400,
      error: "stroke points must be a non-empty array",
    };
  }
  if (raw.points.length > MAX_STROKE_POINTS) {
    return {
      ok: false,
      status: 413,
      error: `stroke cannot exceed ${MAX_STROKE_POINTS} points`,
    };
  }

  const points: StrokePoint[] = [];
  let minX = Number.POSITIVE_INFINITY;
  let minY = Number.POSITIVE_INFINITY;
  let maxX = Number.NEGATIVE_INFINITY;
  let maxY = Number.NEGATIVE_INFINITY;

  for (const pt of raw.points) {
    if (
      pt === null ||
      typeof pt !== "object" ||
      !isCoord((pt as Record<string, unknown>).x) ||
      !isCoord((pt as Record<string, unknown>).y)
    ) {
      return {
        ok: false,
        status: 400,
        error: "each stroke point must have finite numeric x and y coordinates",
      };
    }
    const x = round1((pt as StrokePoint).x);
    const y = round1((pt as StrokePoint).y);
    const pRaw = (pt as Record<string, unknown>).p;
    if (pRaw === undefined) {
      points.push({ x, y });
    } else if (
      typeof pRaw === "number" &&
      Number.isFinite(pRaw) &&
      pRaw >= 0 &&
      pRaw <= 1
    ) {
      points.push({ x, y, p: Math.round(pRaw * 100) / 100 });
    } else {
      return {
        ok: false,
        status: 400,
        error: "stroke point pressure must be a number between 0 and 1",
      };
    }
    if (x < minX) minX = x;
    if (y < minY) minY = y;
    if (x > maxX) maxX = x;
    if (y > maxY) maxY = y;
  }

  const bbox: StrokeBBox = {
    x: round1(minX),
    y: round1(minY),
    width: round1(maxX - minX),
    height: round1(maxY - minY),
  };

  const docWidth = isPositiveDim(raw.docWidth)
    ? round1(raw.docWidth)
    : Math.max(1, round1(maxX + 40));
  const docHeight = isPositiveDim(raw.docHeight)
    ? round1(raw.docHeight)
    : Math.max(1, round1(maxY + 40));

  const version =
    typeof raw.version === "number" &&
    Number.isInteger(raw.version) &&
    raw.version >= 1 &&
    raw.version <= defaultVersion
      ? raw.version
      : defaultVersion;

  return {
    ok: true,
    value: {
      kind: "stroke",
      version,
      payload: {
        color,
        width,
        points,
        bbox,
        section: cleanText(raw.section, MAX_SECTION_CHARS),
        docWidth,
        docHeight,
      },
    },
  };
}

function validateCommentItem(
  raw: Record<string, unknown>,
  defaultVersion: number,
): ValidationResult<ParsedItem> {
  const textRaw = raw.text;
  if (typeof textRaw !== "string" || textRaw.trim().length === 0) {
    return { ok: false, status: 400, error: "comment text is required" };
  }
  const text = textRaw.trim();
  if (byteLength(text) > MAX_COMMENT_TEXT_BYTES) {
    return {
      ok: false,
      status: 413,
      error: `comment text exceeds ${MAX_COMMENT_TEXT_BYTES} bytes`,
    };
  }

  const quoteRaw =
    raw.quote === undefined || raw.quote === null ? "" : raw.quote;
  if (typeof quoteRaw !== "string") {
    return { ok: false, status: 400, error: "quote must be a string" };
  }
  const quote = quoteRaw.trim();
  if (byteLength(quote) > MAX_QUOTE_BYTES) {
    return {
      ok: false,
      status: 413,
      error: `quote exceeds ${MAX_QUOTE_BYTES} bytes`,
    };
  }

  const prefix =
    typeof raw.prefix === "string" ? raw.prefix.slice(-MAX_CONTEXT_BYTES) : "";
  const suffix =
    typeof raw.suffix === "string"
      ? raw.suffix.slice(0, MAX_CONTEXT_BYTES)
      : "";

  let author: string | null = null;
  if (raw.author !== undefined && raw.author !== null) {
    if (typeof raw.author !== "string") {
      return {
        ok: false,
        status: 400,
        error: "author must be a string or null",
      };
    }
    const trimmed = raw.author.trim();
    if (trimmed.length > MAX_AUTHOR_CHARS) {
      return {
        ok: false,
        status: 400,
        error: `author exceeds ${MAX_AUTHOR_CHARS} characters`,
      };
    }
    author = trimmed.length > 0 ? trimmed : null;
  }

  const xRaw = raw.x === undefined ? 0 : raw.x;
  const yRaw = raw.y === undefined ? 0 : raw.y;
  if (!isCoord(xRaw) || !isCoord(yRaw)) {
    return {
      ok: false,
      status: 400,
      error: "comment x and y must be finite coordinates",
    };
  }
  const x = round1(xRaw);
  const y = round1(yRaw);

  const docWidth = isPositiveDim(raw.docWidth)
    ? round1(raw.docWidth)
    : Math.max(1, round1(x + 40));
  const docHeight = isPositiveDim(raw.docHeight)
    ? round1(raw.docHeight)
    : Math.max(1, round1(y + 40));

  const version =
    typeof raw.version === "number" &&
    Number.isInteger(raw.version) &&
    raw.version >= 1 &&
    raw.version <= defaultVersion
      ? raw.version
      : defaultVersion;

  return {
    ok: true,
    value: {
      kind: "comment",
      version,
      payload: {
        quote,
        prefix,
        suffix,
        text,
        author,
        section: cleanText(raw.section, MAX_SECTION_CHARS),
        x,
        y,
        docWidth,
        docHeight,
      },
    },
  };
}

function validateItem(
  raw: unknown,
  defaultVersion: number,
): ValidationResult<ParsedItem> {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    return {
      ok: false,
      status: 400,
      error: "annotation must be a JSON object",
    };
  }
  const obj = raw as Record<string, unknown>;
  if (obj.kind === "stroke") return validateStroke(obj, defaultVersion);
  if (obj.kind === "comment") return validateCommentItem(obj, defaultVersion);
  return {
    ok: false,
    status: 400,
    error: 'annotation kind must be "stroke" or "comment"',
  };
}

function hydrateAnnotation(record: AnnotationRecord): AnnotationItem | null {
  try {
    const parsed = JSON.parse(record.payload) as Record<string, unknown>;
    if (record.kind === "stroke") {
      const payload = parsed as unknown as StrokePayload;
      return {
        id: record.id,
        artifactId: record.artifactId,
        kind: "stroke",
        version: record.version,
        color: payload.color,
        width: payload.width,
        points: payload.points,
        bbox: payload.bbox,
        section: payload.section ?? "",
        docWidth: payload.docWidth ?? 1,
        docHeight: payload.docHeight ?? 1,
        createdAt: record.createdAt,
        updatedAt: record.updatedAt,
      };
    }
    const payload = parsed as unknown as CommentPayload;
    return {
      id: record.id,
      artifactId: record.artifactId,
      kind: "comment",
      version: record.version,
      quote: payload.quote ?? "",
      prefix: payload.prefix ?? "",
      suffix: payload.suffix ?? "",
      text: payload.text,
      author: payload.author ?? null,
      section: payload.section ?? "",
      x: payload.x ?? 0,
      y: payload.y ?? 0,
      docWidth: payload.docWidth ?? 1,
      docHeight: payload.docHeight ?? 1,
      createdAt: record.createdAt,
      updatedAt: record.updatedAt,
    };
  } catch {
    return null;
  }
}

function strokePathD(points: StrokePoint[]): string {
  if (points.length === 0) return "";
  if (points.length === 1) {
    return `M ${points[0].x} ${points[0].y} L ${points[0].x + 0.1} ${points[0].y}`;
  }
  if (points.length === 2) {
    return `M ${points[0].x} ${points[0].y} L ${points[1].x} ${points[1].y}`;
  }
  let d = `M ${points[0].x} ${points[0].y}`;
  for (let i = 1; i < points.length - 1; i += 1) {
    const midX = round1((points[i].x + points[i + 1].x) / 2);
    const midY = round1((points[i].y + points[i + 1].y) / 2);
    d += ` Q ${points[i].x} ${points[i].y} ${midX} ${midY}`;
  }
  const last = points[points.length - 1];
  d += ` L ${last.x} ${last.y}`;
  return d;
}

export function buildAnnotationsSvg(
  strokes: AnnotationStroke[],
  comments: AnnotationComment[],
): string {
  if (strokes.length === 0 && comments.length === 0) return "";
  let width = 800;
  let height = 600;
  for (const s of strokes) {
    width = Math.max(width, s.docWidth, s.bbox.x + s.bbox.width + 24);
    height = Math.max(height, s.docHeight, s.bbox.y + s.bbox.height + 24);
  }
  for (const c of comments) {
    width = Math.max(width, c.docWidth, c.x + 32);
    height = Math.max(height, c.docHeight, c.y + 32);
  }
  const w = Math.ceil(width);
  const h = Math.ceil(height);
  const parts: string[] = [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}">`,
  ];

  for (const s of strokes) {
    const color = HEX_COLOR_RE.test(s.color) ? s.color : "#ef4444";
    const sectionAttr = s.section
      ? ` data-section="${escapeHtml(s.section)}"`
      : "";
    if (s.points.some((pt) => typeof pt.p === "number")) {
      parts.push(
        `<path data-stroke-id="${escapeHtml(s.id)}"${sectionAttr} d="${strokeRibbonD(s.points, s.width)}" fill="${color}" stroke="${color}" stroke-width="${round1(s.width * RIBBON_EDGE)}" stroke-linecap="round" stroke-linejoin="round"/>`,
      );
      continue;
    }
    const d = strokePathD(s.points);
    parts.push(
      `<path data-stroke-id="${escapeHtml(s.id)}"${sectionAttr} d="${d}" fill="none" stroke="${color}" stroke-width="${s.width}" stroke-linecap="round" stroke-linejoin="round"/>`,
    );
  }

  comments.forEach((cm, idx) => {
    const num = idx + 1;
    const tip = [
      cm.section ? `[${cm.section}]` : "",
      cm.quote ? `"${cm.quote}"` : "",
      cm.text,
    ]
      .filter(Boolean)
      .join(" — ");
    parts.push(
      `<g data-comment-id="${escapeHtml(cm.id)}" data-comment-index="${num}"><title>${escapeHtml(tip)}</title><circle cx="${cm.x}" cy="${cm.y}" r="13" fill="#ef4444" stroke="#ffffff" stroke-width="2"/><text x="${cm.x}" y="${cm.y + 4}" text-anchor="middle" font-family="system-ui,sans-serif" font-size="11" font-weight="700" fill="#ffffff">${num}</text></g>`,
    );
  });

  parts.push("</svg>");
  return parts.join("");
}

async function isOwner(
  c: Context<AppContext>,
  record: ArtifactRecord,
): Promise<boolean> {
  const token = bearerToken(c);
  if (token !== null) {
    const hash = await sha256Hex(token);
    if (timingSafeEqual(hash, record.tokenHash)) return true;
    if (
      record.channelHash !== null &&
      timingSafeEqual(hash, record.channelHash)
    ) {
      return true;
    }
  }
  return c.get("authorizer").canManage(c, record);
}

type AccessResult =
  | { ok: true; record: ArtifactRecord; owner: boolean }
  | { ok: false; response: Response };

// Enforce the same access rules as the artifact itself:
// - Key-gated ("private" | "org"): requires authorizeView or owner, else 404.
// - Password-protected (encrypted): server holds only ciphertext, so require
//   owner / write-token authorization (403 otherwise) so an unauthenticated
//   caller cannot read or inject plaintext quotes/annotations.
async function resolveAccess(
  c: Context<AppContext>,
  versionOverride?: number,
): Promise<AccessResult> {
  const store = storeFrom(c);
  const id = c.req.param("id") ?? "";
  if (id === SCRATCHPAD_ID) {
    await ensureScratchpad(c);
  }
  const record = await store.get(id);
  if (record === null) {
    return {
      ok: false,
      response: c.json({ error: "artifact not found" }, 404, NO_STORE),
    };
  }
  const owner = await isOwner(c, record);
  if (
    !owner &&
    !(await c.get("authorizer").authorizeView(c, record, versionOverride))
  ) {
    return {
      ok: false,
      response: c.json({ error: "artifact not found" }, 404, NO_STORE),
    };
  }

  let isEncrypted = record.encrypted;
  if (!isEncrypted && versionOverride !== undefined) {
    const meta = await store.getContentMeta(record.id, versionOverride);
    if (meta === null || meta.encrypted) isEncrypted = true;
  }
  if (isEncrypted && !owner) {
    return {
      ok: false,
      response: c.json(
        {
          error:
            "annotations on password-protected artifacts require owner or write-token authorization",
        },
        403,
        NO_STORE,
      ),
    };
  }
  return { ok: true, record, owner };
}

async function authorizeAnnotationMutation(
  c: Context<AppContext>,
  owner: boolean,
  deleteTokenHash: string | null,
): Promise<{ ok: true } | { ok: false; status: 401 | 403; error: string }> {
  if (owner) return { ok: true };
  const token = bearerToken(c);
  if (token === null) {
    return { ok: false, status: 401, error: "missing bearer token" };
  }
  if (deleteTokenHash !== null) {
    const hash = await sha256Hex(token);
    if (timingSafeEqual(hash, deleteTokenHash)) return { ok: true };
  }
  return {
    ok: false,
    status: 403,
    error: "not authorized for this annotation",
  };
}

async function snapshotPayload(
  c: Context<AppContext>,
  record: ArtifactRecord,
  versionFilter?: number,
) {
  const rows = await storeFrom(c).listAnnotations(record.id);
  const comments: AnnotationComment[] = [];
  const strokes: AnnotationStroke[] = [];
  let updatedAt = record.updatedAt;

  for (const row of rows) {
    if (versionFilter !== undefined && row.version !== versionFilter) continue;
    const item = hydrateAnnotation(row);
    if (item === null) continue;
    if (item.updatedAt > updatedAt) updatedAt = item.updatedAt;
    if (item.kind === "stroke") strokes.push(item);
    else comments.push(item);
  }

  let documentPayload:
    | { title: string; body: string; surface: string; updatedAt: string }
    | undefined;
  if (record.stateMode !== null && !record.encrypted) {
    const docState = await storeFrom(c).getState(
      record.id,
      BLANK_DOC_STATE_KEY,
    );
    if (
      docState !== null &&
      docState.value !== null &&
      typeof docState.value === "object"
    ) {
      const val = docState.value as Record<string, unknown>;
      if (typeof val.title === "string" || typeof val.body === "string") {
        if (docState.updatedAt > updatedAt) updatedAt = docState.updatedAt;
        documentPayload = {
          title: typeof val.title === "string" ? val.title : "",
          body: typeof val.body === "string" ? val.body : "",
          surface: typeof val.surface === "string" ? val.surface : "dots",
          updatedAt: docState.updatedAt,
        };
      }
    }
  }

  return {
    artifactId: record.id,
    title: record.title,
    version: versionFilter ?? record.currentVersion,
    updatedAt,
    ...(documentPayload !== undefined ? { document: documentPayload } : {}),
    comments,
    strokes,
    drawingSvg: buildAnnotationsSvg(strokes, comments),
  };
}

export const annotationsApi = new Hono<AppContext>();

annotationsApi.get("/artifacts/:id/annotations", async (c) => {
  const rawV = c.req.query("v");
  let versionFilter: number | undefined;
  const store = storeFrom(c);
  const record = await store.get(c.req.param("id") ?? "");
  if (record === null) {
    return c.json({ error: "artifact not found" }, 404, NO_STORE);
  }
  if (rawV !== undefined) {
    const parsed = parseVersionParam(rawV, record.currentVersion);
    if (typeof parsed !== "number") {
      return c.json({ error: parsed.error }, parsed.status, NO_STORE);
    }
    versionFilter = parsed;
  }
  const access = await resolveAccess(c, versionFilter);
  if (!access.ok) return access.response;
  const data = await snapshotPayload(c, access.record, versionFilter);
  const headers: Record<string, string> = access.owner
    ? { ...NO_STORE, "x-oa-can-manage": "1" }
    : NO_STORE;
  return c.json(data, 200, headers);
});

annotationsApi.post("/artifacts/:id/annotations", async (c) => {
  const access = await resolveAccess(c);
  if (!access.ok) return access.response;

  const declared = Number(c.req.header("content-length") ?? "0");
  if (declared > MAX_ANNOTATION_BODY_BYTES) {
    return c.json(
      { error: "annotation payload too large (max 256 KiB)" },
      413,
      NO_STORE,
    );
  }

  const limiter = c.env.STATE_LIMITER;
  if (!access.owner && limiter) {
    const ip = c.req.header("cf-connecting-ip") ?? "unknown";
    if (!(await limiter.limit({ key: ip })).success) {
      return c.json({ error: "too many writes; wait a minute" }, 429, NO_STORE);
    }
  }

  let rawText: string;
  try {
    rawText = await c.req.text();
  } catch {
    return c.json({ error: "request body must be JSON" }, 400, NO_STORE);
  }
  if (byteLength(rawText) > MAX_ANNOTATION_BODY_BYTES) {
    return c.json(
      { error: "annotation payload too large (max 256 KiB)" },
      413,
      NO_STORE,
    );
  }

  let body: Record<string, unknown>;
  try {
    const parsed = JSON.parse(rawText) as unknown;
    if (
      parsed === null ||
      typeof parsed !== "object" ||
      Array.isArray(parsed)
    ) {
      return c.json(
        { error: "request body must be a JSON object" },
        400,
        NO_STORE,
      );
    }
    body = parsed as Record<string, unknown>;
  } catch {
    return c.json({ error: "request body must be JSON" }, 400, NO_STORE);
  }

  const isBatch = Array.isArray(body.items);
  const rawItems: unknown[] = isBatch ? (body.items as unknown[]) : [body];
  if (rawItems.length === 0) {
    return c.json({ error: "items must not be empty" }, 400, NO_STORE);
  }
  if (rawItems.length > MAX_BATCH_ITEMS) {
    return c.json(
      { error: `batch cannot exceed ${MAX_BATCH_ITEMS} annotations` },
      413,
      NO_STORE,
    );
  }

  const validated: ParsedItem[] = [];
  for (const rawItem of rawItems) {
    const res = validateItem(rawItem, access.record.currentVersion);
    if (!res.ok) return c.json({ error: res.error }, res.status, NO_STORE);
    validated.push(res.value);
  }

  const store = storeFrom(c);
  const existingCount = await store.countAnnotations(access.record.id);
  if (existingCount + validated.length > MAX_ANNOTATIONS_PER_ARTIFACT) {
    return c.json(
      {
        error: `artifact already has too many annotations (max ${MAX_ANNOTATIONS_PER_ARTIFACT})`,
      },
      413,
      NO_STORE,
    );
  }

  const created: AnnotationItem[] = [];
  const deleteTokens: Record<string, string> = {};

  for (const item of validated) {
    const deleteToken = generateWriteToken();
    const record = await store.addAnnotation(
      access.record.id,
      item.kind,
      item.version,
      JSON.stringify(item.payload),
      await sha256Hex(deleteToken),
    );
    const hydrated = hydrateAnnotation(record);
    if (hydrated) {
      created.push(hydrated);
      deleteTokens[hydrated.id] = deleteToken;
    }
  }

  const snap = await snapshotPayload(c, access.record);
  if (isBatch) {
    return c.json(
      {
        annotations: created,
        deleteTokens,
        drawingSvg: snap.drawingSvg,
      },
      201,
      NO_STORE,
    );
  }
  const single = created[0];
  return c.json(
    {
      id: single.id,
      annotation: single,
      deleteToken: deleteTokens[single.id],
      drawingSvg: snap.drawingSvg,
    },
    201,
    NO_STORE,
  );
});

annotationsApi.patch("/artifacts/:id/annotations/:annId", async (c) => {
  const access = await resolveAccess(c);
  if (!access.ok) return access.response;

  const store = storeFrom(c);
  const annId = c.req.param("annId");
  const existing = await store.getAnnotationAuth(access.record.id, annId);
  if (existing === null) {
    return c.json({ error: "annotation not found" }, 404, NO_STORE);
  }
  if (existing.kind !== "comment") {
    return c.json(
      { error: "only comment annotations can be edited" },
      400,
      NO_STORE,
    );
  }

  const auth = await authorizeAnnotationMutation(
    c,
    access.owner,
    existing.deleteTokenHash,
  );
  if (!auth.ok) return c.json({ error: auth.error }, auth.status, NO_STORE);

  let body: Record<string, unknown>;
  try {
    body = await c.req.json<Record<string, unknown>>();
  } catch {
    return c.json({ error: "request body must be JSON" }, 400, NO_STORE);
  }
  if (typeof body.text !== "string" || body.text.trim().length === 0) {
    return c.json({ error: "comment text is required" }, 400, NO_STORE);
  }
  const text = body.text.trim();
  if (byteLength(text) > MAX_COMMENT_TEXT_BYTES) {
    return c.json(
      { error: `comment text exceeds ${MAX_COMMENT_TEXT_BYTES} bytes` },
      413,
      NO_STORE,
    );
  }

  const currentPayload = JSON.parse(existing.payload) as CommentPayload;
  const nextPayload: CommentPayload = { ...currentPayload, text };
  const updated = await store.updateAnnotationPayload(
    access.record.id,
    annId,
    JSON.stringify(nextPayload),
  );
  if (updated === null) {
    return c.json({ error: "annotation not found" }, 404, NO_STORE);
  }
  const snap = await snapshotPayload(c, access.record);
  return c.json(
    { annotation: hydrateAnnotation(updated), drawingSvg: snap.drawingSvg },
    200,
    NO_STORE,
  );
});

annotationsApi.delete("/artifacts/:id/annotations/:annId", async (c) => {
  const access = await resolveAccess(c);
  if (!access.ok) return access.response;

  const store = storeFrom(c);
  const annId = c.req.param("annId");
  const existing = await store.getAnnotationAuth(access.record.id, annId);
  if (existing === null) {
    return c.json({ error: "annotation not found" }, 404, NO_STORE);
  }

  const auth = await authorizeAnnotationMutation(
    c,
    access.owner,
    existing.deleteTokenHash,
  );
  if (!auth.ok) return c.json({ error: auth.error }, auth.status, NO_STORE);

  await store.deleteAnnotation(access.record.id, annId);
  const snap = await snapshotPayload(c, access.record);
  return c.json(
    { ok: true, id: annId, drawingSvg: snap.drawingSvg },
    200,
    NO_STORE,
  );
});

annotationsApi.delete("/artifacts/:id/annotations", async (c) => {
  const access = await resolveAccess(c);
  if (!access.ok) return access.response;

  const store = storeFrom(c);
  if (access.owner) {
    const deleted = await store.clearAnnotations(access.record.id);
    return c.json({ ok: true, deleted, drawingSvg: "" }, 200, NO_STORE);
  }

  let body: Record<string, unknown> | null = null;
  try {
    const text = await c.req.text();
    if (text.trim().length > 0) {
      body = JSON.parse(text) as Record<string, unknown>;
    }
  } catch {
    return c.json({ error: "request body must be JSON" }, 400, NO_STORE);
  }

  const tokensMap =
    body &&
    typeof body.tokens === "object" &&
    body.tokens !== null &&
    !Array.isArray(body.tokens)
      ? (body.tokens as Record<string, unknown>)
      : null;

  if (!tokensMap || Object.keys(tokensMap).length === 0) {
    return c.json({ error: "missing bearer token" }, 401, NO_STORE);
  }

  const entries = Object.entries(tokensMap).slice(
    0,
    MAX_ANNOTATIONS_PER_ARTIFACT,
  );
  const authorizedIds: string[] = [];
  for (const [annId, tok] of entries) {
    if (typeof tok !== "string" || tok.length === 0) continue;
    const row = await store.getAnnotationAuth(access.record.id, annId);
    if (!row?.deleteTokenHash) continue;
    const hash = await sha256Hex(tok);
    if (timingSafeEqual(hash, row.deleteTokenHash)) {
      authorizedIds.push(annId);
    }
  }
  if (authorizedIds.length === 0) {
    return c.json(
      { error: "not authorized to clear these annotations" },
      403,
      NO_STORE,
    );
  }

  const deleted = await store.deleteAnnotationsByIds(
    access.record.id,
    authorizedIds,
  );
  const snap = await snapshotPayload(c, access.record);
  return c.json(
    { ok: true, deleted, drawingSvg: snap.drawingSvg },
    200,
    NO_STORE,
  );
});
