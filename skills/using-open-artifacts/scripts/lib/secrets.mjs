// The secrets a request carries: the Authorization bearer value, the
// X-OA-Key and X-Create-Token headers, and a JSON body's "channel". Headers
// are read through `new Headers()`, so any case, a plain object, an array of
// pairs or a Headers object all count; the host check in artifact.mjs cannot
// be skipped by the shape of a caller's headers.
export function secretsIn(init = {}) {
  const headers = new Headers(init.headers ?? {});
  const out = [];
  const auth = headers.get("authorization");
  if (auth) out.push(auth.replace(/^Bearer\s+/i, ""));
  const key = headers.get("x-oa-key");
  if (key) out.push(key);
  const createToken = headers.get("x-create-token");
  if (createToken) out.push(createToken);
  if (typeof init.body === "string") {
    try {
      const body = JSON.parse(init.body);
      if (typeof body?.channel === "string") out.push(body.channel);
    } catch {}
  }
  return out;
}

const REDACTED = "[REDACTED]";

// Scrub every known secret (literal and URL-encoded forms) plus common auth
// header, token-prefix, JSON credential field, and URL credential patterns
// before any CLI output or error message is printed.
export function redactSecrets(input, knownSecrets = []) {
  let text = typeof input === "string" ? input : String(input ?? "");
  if (!text) return text;

  const exact = new Set();
  for (const candidate of knownSecrets ?? []) {
    if (typeof candidate !== "string") continue;
    const value = candidate.trim();
    if (value.length < 4) continue;
    exact.add(value);
    const encoded = encodeURIComponent(value);
    if (encoded !== value && encoded.length >= 4) exact.add(encoded);
  }
  // Longest-first so a shorter substring secret never partially masks a longer one.
  const ordered = [...exact].sort((a, b) => b.length - a.length);
  for (const secret of ordered) {
    if (text.includes(secret)) {
      text = text.replaceAll(secret, REDACTED);
    }
  }

  // Defense-in-depth pattern scrubbing for echoed headers/tokens/URLs.
  text = text
    .replace(
      /(authorization\s*:\s*(?:bearer\s+)?)([^\s"',;}\]]+)/gi,
      `$1${REDACTED}`,
    )
    .replace(/\b(bearer\s+)([A-Za-z0-9._~+/=-]{8,})/gi, `$1${REDACTED}`)
    .replace(
      /((?:x-oa-key|x-create-token)\s*:\s*)([^\s"',;}\]]+)/gi,
      `$1${REDACTED}`,
    )
    .replace(
      /("(?:createToken|apiKey|writeToken|ownerKey|ownerHeaderKey|channelToken|accessKey)"\s*:\s*")([^"]+)(")/gi,
      `$1${REDACTED}$3`,
    )
    .replace(/\b(?:oak|oah|sk|wt|ch)_[A-Za-z0-9_-]{8,}\b/g, REDACTED)
    .replace(
      /([a-z][a-z0-9+.-]*:\/\/)([^/\s@:]+:[^/\s@]+@)/gi,
      `$1${REDACTED}@`,
    )
    .replace(
      /([?&](?:token|api_key|apiKey|create_token|createToken|key|access_key|password)=)([^&\s"']+)/gi,
      `$1${REDACTED}`,
    );

  return text;
}
