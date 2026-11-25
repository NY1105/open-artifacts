import { describe, expect, it } from "vitest";

// Round 3 (C): the host check reads secrets from any header shape, so a
// caller cannot skip it by writing "Authorization" or passing a Headers
// object. The path is a variable so the CLI typecheck does not follow it.
const LIB = "../../skills/using-open-artifacts/scripts/lib/secrets.mjs";
type Lib = { secretsIn: (init: RequestInit) => string[] };

describe("secretsIn finds every secret a request carries", () => {
  it("mixed-case header names in a plain object", async () => {
    const { secretsIn } = (await import(LIB)) as Lib;
    expect(
      secretsIn({
        headers: { Authorization: "Bearer tok_a", "X-OA-Key": "oak_b" },
      }).sort(),
    ).toEqual(["oak_b", "tok_a"]);
  });

  it("a Headers object and an array of pairs", async () => {
    const { secretsIn } = (await import(LIB)) as Lib;
    expect(
      secretsIn({ headers: new Headers({ AUTHORIZATION: "Bearer tok_c" }) }),
    ).toEqual(["tok_c"]);
    expect(secretsIn({ headers: [["x-Oa-KEY", "oak_d"]] })).toEqual(["oak_d"]);
  });

  it("the channel token in a JSON body", async () => {
    const { secretsIn } = (await import(LIB)) as Lib;
    expect(secretsIn({ body: JSON.stringify({ channel: "ch_e" }) })).toEqual([
      "ch_e",
    ]);
  });
});
