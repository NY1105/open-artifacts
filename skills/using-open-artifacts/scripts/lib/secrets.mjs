// The secrets a request carries: the Authorization bearer value, the
// X-OA-Key header and a JSON body's "channel". Headers are read through
// `new Headers()`, so any case, a plain object, an array of pairs or a Headers
// object all count; the host check in artifact.mjs cannot be skipped by the
// shape of a caller's headers.
export function secretsIn(init = {}) {
  const headers = new Headers(init.headers ?? {});
  const out = [];
  const auth = headers.get("authorization");
  if (auth) out.push(auth.replace(/^Bearer\s+/i, ""));
  const key = headers.get("x-oa-key");
  if (key) out.push(key);
  if (typeof init.body === "string") {
    try {
      const body = JSON.parse(init.body);
      if (typeof body?.channel === "string") out.push(body.channel);
    } catch {}
  }
  return out;
}
