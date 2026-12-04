// Server-held content-key sealing for per-teammate password-free unlock.
//
// Each encrypted artifact version has a 32-byte AES-256-GCM page key. When
// sealed with the Worker secret CONTENT_KEY_WRAP_SECRET (HKDF-SHA-256 per
// artifact + AES-256-GCM with AAD "<artifactId>:<version>:<salt>"), individual
// revocable teammate keys can unwrap the page key on demand via
// GET /api/artifacts/:id/key without sharing keys or re-encrypting artifacts
// whenever teammates join or are revoked.

export interface SealedContentKey {
  iv: string;
  wrappedKey: string;
}

const WRAP_SALT = "open-artifacts-team-wrap-v1";
const RAW_KEY_BYTES = 32;
const IV_BYTES = 12;

const te = new TextEncoder();

function toBase64(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i += 1) {
    s += String.fromCharCode(bytes[i]);
  }
  return btoa(s);
}

function fromBase64(value: string): Uint8Array | null {
  if (typeof value !== "string" || value.length === 0) return null;
  try {
    const bin = atob(value);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

export function validateTeamKeyBase64(
  raw: unknown,
): { ok: true; bytes: Uint8Array } | { ok: false; error: string } {
  if (typeof raw !== "string") {
    return {
      ok: false,
      error: "teamKey must be 32 bytes of base64",
    };
  }
  const bytes = fromBase64(raw.trim());
  if (bytes === null || bytes.length !== RAW_KEY_BYTES) {
    return {
      ok: false,
      error: "teamKey must be 32 bytes of base64",
    };
  }
  return { ok: true, bytes };
}

async function deriveArtifactKek(
  secret: string,
  artifactId: string,
): Promise<CryptoKey> {
  const ikm = await crypto.subtle.importKey(
    "raw",
    te.encode(secret),
    "HKDF",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: te.encode(WRAP_SALT),
      info: te.encode(`artifact:${artifactId}`),
    },
    ikm,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

function wrapAad(
  artifactId: string,
  version: number,
  salt: string,
): Uint8Array {
  return te.encode(`${artifactId}:${version}:${salt}`);
}

export async function sealContentKey(
  secret: string,
  artifactId: string,
  version: number,
  salt: string,
  rawKeyBytes: Uint8Array,
): Promise<SealedContentKey> {
  if (rawKeyBytes.length !== RAW_KEY_BYTES) {
    throw new Error("raw content key must be 32 bytes");
  }
  const kek = await deriveArtifactKek(secret, artifactId);
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const encrypted = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: wrapAad(artifactId, version, salt),
    },
    kek,
    rawKeyBytes,
  );
  return {
    iv: toBase64(iv),
    wrappedKey: toBase64(new Uint8Array(encrypted)),
  };
}

export async function unsealContentKey(
  secret: string,
  artifactId: string,
  version: number,
  salt: string,
  sealed: SealedContentKey,
): Promise<string> {
  const iv = fromBase64(sealed.iv);
  const wrapped = fromBase64(sealed.wrappedKey);
  if (iv === null || iv.length !== IV_BYTES || wrapped === null) {
    throw new Error("corrupt sealed content key");
  }
  const kek = await deriveArtifactKek(secret, artifactId);
  const plain = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: wrapAad(artifactId, version, salt),
    },
    kek,
    wrapped,
  );
  const raw = new Uint8Array(plain);
  if (raw.length !== RAW_KEY_BYTES) {
    throw new Error("unexpected unsealed key length");
  }
  return toBase64(raw);
}
