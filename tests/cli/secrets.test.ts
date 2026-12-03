import { describe, expect, it } from "vitest";

// Round 3 (C): the host check reads secrets from any header shape, so a
// caller cannot skip it by writing "Authorization" or passing a Headers
// object. The path is a variable so the CLI typecheck does not follow it.
const LIB = "../../skills/using-open-artifacts/scripts/lib/secrets.mjs";
type Lib = {
  secretsIn: (init: RequestInit) => string[];
  redactSecrets: (input: unknown, knownSecrets?: Iterable<string>) => string;
};

describe("secretsIn finds every secret a request carries", () => {
  it("mixed-case header names in a plain object", async () => {
    const { secretsIn } = (await import(LIB)) as Lib;
    expect(
      secretsIn({
        headers: {
          Authorization: "Bearer tok_a",
          "X-OA-Key": "oak_b",
          "X-Create-Token": "ct_f",
        },
      }).sort(),
    ).toEqual(["ct_f", "oak_b", "tok_a"]);
  });

  it("a Headers object and an array of pairs", async () => {
    const { secretsIn } = (await import(LIB)) as Lib;
    expect(
      secretsIn({ headers: new Headers({ AUTHORIZATION: "Bearer tok_c" }) }),
    ).toEqual(["tok_c"]);
    expect(secretsIn({ headers: [["x-Oa-KEY", "oak_d"]] })).toEqual(["oak_d"]);
    expect(
      secretsIn({ headers: new Headers({ "x-create-token": "ct_g" }) }),
    ).toEqual(["ct_g"]);
  });

  it("the channel token in a JSON body", async () => {
    const { secretsIn } = (await import(LIB)) as Lib;
    expect(secretsIn({ body: JSON.stringify({ channel: "ch_e" }) })).toEqual([
      "ch_e",
    ]);
  });
});

describe("redactSecrets scrubs known secrets and secret patterns", () => {
  it("redacts exact known secrets including URL-encoded forms", async () => {
    const { redactSecrets } = (await import(LIB)) as Lib;
    const token = "custom+create/token=9876543210";
    const input = `rejected ${token} and url ?t=${encodeURIComponent(token)}`;
    const out = redactSecrets(input, [token]);
    expect(out).not.toContain(token);
    expect(out).not.toContain(encodeURIComponent(token));
    expect(out).toBe("rejected [REDACTED] and url ?t=[REDACTED]");
  });

  it("redacts auth headers, prefixed OA tokens, JSON secret fields, and URL credentials", async () => {
    const { redactSecrets } = (await import(LIB)) as Lib;
    const lines = [
      "Authorization: Bearer supersecret_bearer_token_1234",
      "X-OA-Key: oak_dummyownerkey_1234567890abcdef",
      "X-Create-Token: dummy_create_token_xyz",
      '{"createToken":"plain_secret_abc","apiKey":"sk_dummyapikey_1234567890","writeToken":"wt_dummywrite_1234567890"}',
      "oah_dummyheaderkey_1234567890abcdef ch_dummychannel_1234567890",
      "https://alice:topsecretpass@artifacts.example.test/api?token=qtok123&api_key=qkey456",
    ].join("\n");
    const out = redactSecrets(lines, []);
    for (const secret of [
      "supersecret_bearer_token_1234",
      "oak_dummyownerkey_1234567890abcdef",
      "dummy_create_token_xyz",
      "plain_secret_abc",
      "sk_dummyapikey_1234567890",
      "wt_dummywrite_1234567890",
      "oah_dummyheaderkey_1234567890abcdef",
      "ch_dummychannel_1234567890",
      "topsecretpass",
      "qtok123",
      "qkey456",
    ]) {
      expect(out).not.toContain(secret);
    }
    expect(out).toContain("[REDACTED]");
  });

  it("preserves normal artifact URLs, key ids, and SHA-256 digests", async () => {
    const { redactSecrets } = (await import(LIB)) as Lib;
    const digest = "a".repeat(64);
    const input = `published https://artifacts.example.test/a/3fKx9mQp2Wvb key k1 SHA-256: ${digest}`;
    expect(redactSecrets(input, ["unrelated_dummy_token"])).toBe(input);
  });
});
