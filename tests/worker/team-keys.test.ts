import { env } from "cloudflare:workers";
import { beforeAll, describe, expect, it } from "vitest";
import type { AppContext } from "../../src/api";
import { createApp } from "../../src/app";
import { defaultAuthorizer } from "../../src/authorizer";
import {
  sealContentKey,
  unsealContentKey,
  validateTeamKeyBase64,
} from "../../src/key-wrap";
import { keyAuthorizer } from "../../src/keys";
import { sha256Hex } from "../../src/tokens";

const BASE = "http://artifacts.test";
type Bindings = AppContext["Bindings"];
const app = createApp(keyAuthorizer(defaultAuthorizer));

const rand = (tag: string) =>
  `oak_${tag}_${[...crypto.getRandomValues(new Uint8Array(16))]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")}`;

const OWNER = rand("owner");
const DEREK = rand("derek");
const HINNES = rand("hinnes");
const TEAM_B = rand("teamb");
const WRAP_SECRET = btoa(
  String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))),
);

let testEnv: Bindings;

function toB64(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i += 1) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

function fromB64(str: string): Uint8Array {
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

async function encryptPage(plaintext: string, password: string) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const baseKey = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  const key = await crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: 100000 },
    baseKey,
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"],
  );
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    new TextEncoder().encode(plaintext),
  );
  const rawKey = new Uint8Array(
    (await crypto.subtle.exportKey("raw", key)) as ArrayBuffer,
  );
  return {
    content: toB64(new Uint8Array(ct)),
    encrypted: {
      salt: toB64(salt),
      iv: toB64(iv),
      iterations: 100000,
    },
    teamKey: toB64(rawKey),
    rawKey,
    iv,
    ct: new Uint8Array(ct),
  };
}

function call(path: string, key?: string, init: RequestInit = {}) {
  const headers = new Headers(init.headers);
  if (key) headers.set("x-oa-key", key);
  return app.fetch(
    new Request(`${BASE}${path}`, { ...init, headers }),
    testEnv,
  );
}

describe("content-key sealing crypto", () => {
  it("seals and unseals a 32-byte AES key and rejects AAD mismatches", async () => {
    const raw = crypto.getRandomValues(new Uint8Array(32));
    const sealed = await sealContentKey(
      WRAP_SECRET,
      "art123",
      1,
      "salt-abc",
      raw,
    );
    const opened = await unsealContentKey(
      WRAP_SECRET,
      "art123",
      1,
      "salt-abc",
      sealed,
    );
    expect(opened).toBe(toB64(raw));

    await expect(
      unsealContentKey(WRAP_SECRET, "other-id", 1, "salt-abc", sealed),
    ).rejects.toThrow();
    await expect(
      unsealContentKey(WRAP_SECRET, "art123", 2, "salt-abc", sealed),
    ).rejects.toThrow();
    await expect(
      unsealContentKey(WRAP_SECRET, "art123", 1, "wrong-salt", sealed),
    ).rejects.toThrow();

    expect(validateTeamKeyBase64("not-32-bytes").ok).toBe(false);
    expect(validateTeamKeyBase64(toB64(raw)).ok).toBe(true);
  });
});

describe("per-teammate scoped keys & password-free unlock", () => {
  let derekKeyId = "";
  let teamADocId = "";
  let teamBDocId = "";
  let privateDocId = "";
  let unassignedLockedId = "";
  let unassignedTeamKey = "";
  const teamAPlaintext = "<h1>Team A Secret Roadmap</h1>";

  beforeAll(async () => {
    testEnv = {
      ...env,
      OWNER_KEY_SHA256: await sha256Hex(OWNER),
      CONTENT_KEY_WRAP_SECRET: WRAP_SECRET,
      KEY_LIMITER: undefined,
      STATE_LIMITER: undefined,
    } as Bindings;

    const mint = async (label: string, groups: string[], rawKey: string) => {
      const res = await call("/api/keys", OWNER, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          label,
          role: "viewer",
          scope: { groups },
          keyHash: await sha256Hex(rawKey),
        }),
      });
      expect(res.status).toBe(201);
      return ((await res.json()) as { id: string }).id;
    };

    derekKeyId = await mint("Derek", ["team-a"], DEREK);
    await mint("Hinnes", ["team-a"], HINNES);
    await mint("Sales", ["team-b"], TEAM_B);

    const encA = await encryptPage(teamAPlaintext, "pw-team-a");
    const resA = await call("/api/artifacts", undefined, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        content: encA.content,
        encrypted: encA.encrypted,
        teamKey: encA.teamKey,
        orgId: "team-a",
        title: "Team A Confidential",
        description: "Team A password doc",
        favicon: "🔒",
      }),
    });
    expect(resA.status).toBe(201);
    teamADocId = ((await resA.json()) as { id: string }).id;

    const encB = await encryptPage("<h1>Team B Pipeline</h1>", "pw-team-b");
    const resB = await call("/api/artifacts", undefined, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        content: encB.content,
        encrypted: encB.encrypted,
        teamKey: encB.teamKey,
        orgId: "team-b",
        title: "Team B Confidential",
        description: "Team B password doc",
        favicon: "💼",
      }),
    });
    expect(resB.status).toBe(201);
    teamBDocId = ((await resB.json()) as { id: string }).id;

    const resPriv = await call("/api/artifacts", undefined, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        content: "<h1>Owner Only Private</h1>",
        visibility: "private",
        title: "Owner Private Doc",
        favicon: "🛡️",
      }),
    });
    expect(resPriv.status).toBe(201);
    privateDocId = ((await resPriv.json()) as { id: string }).id;

    // Existing unassigned password-protected doc (simulating pre-existing doc).
    const encUnassigned = await encryptPage(
      "<h1>Retroactively Shared Doc</h1>",
      "pw-existing",
    );
    unassignedTeamKey = encUnassigned.teamKey;
    const resUn = await call("/api/artifacts", undefined, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        content: encUnassigned.content,
        encrypted: encUnassigned.encrypted,
        title: "Existing Password Doc",
        favicon: "📄",
      }),
    });
    expect(resUn.status).toBe(201);
    unassignedLockedId = ((await resUn.json()) as { id: string }).id;
  });

  it("allows Team A teammates to list and decrypt Team A password docs without typing the password", async () => {
    // Directory shows Team A doc (and excludes Team B, Private, and Unassigned).
    const dirRes = await call("/api/artifacts", DEREK);
    expect(dirRes.status).toBe(200);
    const dirJson = (await dirRes.json()) as {
      role: string;
      artifacts: { id: string }[];
    };
    expect(dirJson.role).toBe("viewer");
    const listedIds = dirJson.artifacts.map((a) => a.id);
    expect(listedIds).toContain(teamADocId);
    expect(listedIds).not.toContain(teamBDocId);
    expect(listedIds).not.toContain(privateDocId);
    expect(listedIds).not.toContain(unassignedLockedId);

    // Unwrap endpoint returns the raw AES-256 key, never cached.
    const keyRes = await call(`/api/artifacts/${teamADocId}/key`, DEREK);
    expect(keyRes.status).toBe(200);
    expect(keyRes.headers.get("cache-control")).toBe("private, no-store");
    const { key: rawKeyB64 } = (await keyRes.json()) as { key: string };

    // Decrypt the R2 ciphertext using the returned raw key -> matches plaintext.
    const rawRes = await call(`/api/artifacts/${teamADocId}/raw`, DEREK);
    expect(rawRes.status).toBe(200);
    const rawJson = (await rawRes.json()) as {
      iv: string;
      ciphertext: string;
      teamKey?: unknown;
    };
    expect(rawJson.teamKey).toBeUndefined();
    const aesKey = await crypto.subtle.importKey(
      "raw",
      fromB64(rawKeyB64),
      "AES-GCM",
      false,
      ["decrypt"],
    );
    const plainBuf = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: fromB64(rawJson.iv) },
      aesKey,
      fromB64(rawJson.ciphertext),
    );
    expect(new TextDecoder().decode(plainBuf)).toBe(teamAPlaintext);
  });

  it("strictly isolates teams, private docs, and key management", async () => {
    // Derek (team-a) cannot unwrap Team B doc (403) or private doc (404).
    expect((await call(`/api/artifacts/${teamBDocId}/key`, DEREK)).status).toBe(
      403,
    );
    expect(
      (await call(`/api/artifacts/${privateDocId}/key`, DEREK)).status,
    ).toBe(404);
    expect(
      (await call(`/api/artifacts/${privateDocId}/raw`, DEREK)).status,
    ).toBe(404);
    expect(
      (await call(`/api/artifacts/${unassignedLockedId}/key`, DEREK)).status,
    ).toBe(403);

    // Unauthenticated caller gets 401 on /key.
    expect((await call(`/api/artifacts/${teamADocId}/key`)).status).toBe(401);

    // Viewer keys cannot read/create/revoke keys (403) or PATCH artifacts (404).
    expect((await call("/api/keys", DEREK)).status).toBe(403);
    expect(
      (
        await call(`/api/artifacts/${teamADocId}`, DEREK, {
          method: "PATCH",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ orgId: "team-b" }),
        })
      ).status,
    ).toBe(404);
  });

  it("revoking Teammate A immediately locks out A while Teammate B keeps full Team A access", async () => {
    const rev = await call(`/api/keys/${derekKeyId}`, OWNER, {
      method: "DELETE",
    });
    expect(rev.status).toBe(200);

    // Derek is immediately rejected (401) everywhere.
    expect((await call("/api/artifacts", DEREK)).status).toBe(401);
    expect((await call(`/api/artifacts/${teamADocId}/key`, DEREK)).status).toBe(
      401,
    );

    // Hinnes (separate key in team-a) still opens Team A doc smoothly.
    expect((await call("/api/artifacts", HINNES)).status).toBe(200);
    expect(
      (await call(`/api/artifacts/${teamADocId}/key`, HINNES)).status,
    ).toBe(200);
  });

  it("owner assigning an existing password doc to team-a seals its key and unlocks it for Team A immediately", async () => {
    // Before assignment: Hinnes cannot unwrap unassignedLockedId (403).
    expect(
      (await call(`/api/artifacts/${unassignedLockedId}/key`, HINNES)).status,
    ).toBe(403);

    // Owner assigns team-a and seals its content key in one PATCH.
    const patchRes = await call(`/api/artifacts/${unassignedLockedId}`, OWNER, {
      method: "PATCH",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        visibility: "public",
        orgId: "team-a",
        teamKey: unassignedTeamKey,
      }),
    });
    expect(patchRes.status).toBe(200);
    expect(await patchRes.json()).toEqual({
      id: unassignedLockedId,
      visibility: "public",
      orgId: "team-a",
      teamKey: true,
    });

    // Hinnes (team-a) immediately sees it in /api/artifacts and unwraps it (200).
    const listJson = (await (await call("/api/artifacts", HINNES)).json()) as {
      artifacts: { id: string }[];
    };
    expect(listJson.artifacts.map((a) => a.id)).toContain(unassignedLockedId);
    expect(
      (await call(`/api/artifacts/${unassignedLockedId}/key`, HINNES)).status,
    ).toBe(200);
    // Team B still gets 403.
    expect(
      (await call(`/api/artifacts/${unassignedLockedId}/key`, TEAM_B)).status,
    ).toBe(403);

    // Removing the team immediately revokes Hinnes's access.
    const clearRes = await call(`/api/artifacts/${unassignedLockedId}`, OWNER, {
      method: "PATCH",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ visibility: "public", orgId: null }),
    });
    expect(clearRes.status).toBe(200);
    expect(
      (await call(`/api/artifacts/${unassignedLockedId}/key`, HINNES)).status,
    ).toBe(403);
  });

  it("renders immediate team/owner key entry, viewer-accessible Keys modal, and team-key unlock toggle", async () => {
    const dirHtml = await (await call("/a/")).text();
    expect(dirHtml).toContain('id="oa-key-form"');
    expect(dirHtml).toContain('id="oa-key-toggle"');
    expect(dirHtml).toContain('id="oa-team-badge"');
    expect(dirHtml).toContain("Enter your team or owner key");
    expect(dirHtml).toContain('id="oa-dir-keys-btn"');
    expect(dirHtml).toContain('id="oa-keys-modal"');
    expect(dirHtml).toContain('id="oa-browser-key"');
    expect(dirHtml).toContain('id="oa-switch-key-form"');
    expect(dirHtml).toContain('id="oa-clear-key-btn"');
    expect(dirHtml).toContain('id="oa-key-mint-form"');

    const unlockHtml = await (await call(`/a/${teamADocId}`)).text();
    expect(unlockHtml).toContain('id="oa-unlock-alt"');
    expect(unlockHtml).toContain("teamKeyDecrypt");
  });

  it("supports direct team URLs (/t/:team and /?team=...) and rejects invalid team slugs", async () => {
    const teamRedirect = await call("/t/eatwhat");
    expect(teamRedirect.status).toBe(302);
    expect(teamRedirect.headers.get("location")).toBe("/a/?team=eatwhat");

    const teamSlash = await call("/t/EatWhat/");
    expect(teamSlash.status).toBe(302);
    expect(teamSlash.headers.get("location")).toBe("/a/?team=eatwhat");

    const rootWithQuery = await call("/?team=eatwhat");
    expect(rootWithQuery.status).toBe(302);
    expect(rootWithQuery.headers.get("location")).toBe("/a/?team=eatwhat");

    const plainRoot = await call("/");
    expect(plainRoot.status).toBe(302);
    expect(plainRoot.headers.get("location")).toBe("/a/");

    const badTeam = await call("/t/not_valid!");
    expect(badTeam.status).toBe(404);
  });

  it("returns non-secret active key metadata in GET /api/artifacts without echoing raw keys or hashes", async () => {
    const viewerRes = await call("/api/artifacts", HINNES);
    expect(viewerRes.status).toBe(200);
    const viewerText = await viewerRes.text();
    expect(viewerText).not.toContain(HINNES);
    expect(viewerText).not.toMatch(/[0-9a-f]{64}/);
    const viewerJson = JSON.parse(viewerText) as {
      role: string;
      key: {
        label: string;
        scope: { groups: string[] };
        groups: string[];
        expiresAt: string | null;
      };
      artifacts: { id: string }[];
    };
    expect(viewerJson.role).toBe("viewer");
    expect(viewerJson.key).toEqual({
      label: "Hinnes",
      scope: { groups: ["team-a"] },
      groups: ["team-a"],
      expiresAt: null,
    });
    expect(viewerJson.artifacts.map((a) => a.id)).toEqual([teamADocId]);

    const ownerRes = await call("/api/artifacts", OWNER);
    expect(ownerRes.status).toBe(200);
    const ownerText = await ownerRes.text();
    expect(ownerText).not.toContain(OWNER);
    expect(ownerText).not.toMatch(/[0-9a-f]{64}/);
    const ownerJson = JSON.parse(ownerText) as {
      role: string;
      key: { label: string; scope: { all: boolean }; expiresAt: string | null };
    };
    expect(ownerJson.role).toBe("owner");
    expect(ownerJson.key.scope).toEqual({ all: true });
    expect(ownerJson.key.expiresAt).toBeNull();
  });

  it("rejects invalid and unauthorized team keys on directory, key-check, and team-gated docs", async () => {
    const bogus = rand("bogus");
    expect((await call("/api/artifacts", bogus)).status).toBe(401);
    expect((await call("/api/key", bogus)).status).toBe(401);
    expect((await call(`/api/artifacts/${teamADocId}/key`, bogus)).status).toBe(
      401,
    );

    // Team B key cannot see Team A docs or access owner /api/keys endpoint.
    const teamBList = (await (await call("/api/artifacts", TEAM_B)).json()) as {
      role: string;
      key: { label: string; scope: { groups: string[] } };
      artifacts: { id: string }[];
    };
    expect(teamBList.role).toBe("viewer");
    expect(teamBList.key.scope).toEqual({ groups: ["team-b"] });
    expect(teamBList.artifacts.map((a) => a.id)).toEqual([teamBDocId]);
    expect((await call("/api/keys", TEAM_B)).status).toBe(403);
  });
});
