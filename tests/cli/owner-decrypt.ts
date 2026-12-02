import { webcrypto } from "node:crypto";
import { runInNewContext } from "node:vm";

// Runs the password page's own ownerDecrypt() (src/wrap.ts unlockShell) under
// Node, so tests prove the CLI's ownerWrap opens in the real viewer code.
// The path is a variable so the CLI typecheck does not follow into Worker code.
const WRAP = "../../src/wrap.ts";

type Envelope = {
  salt: string;
  iv: string;
  iterations: number;
  ciphertext: string;
  ownerWrap?: { iv: string; key: string };
};

export async function viewerOwnerDecrypt(
  envelope: Envelope,
  savedKey: string | null,
): Promise<string | null> {
  const wrap = (await import(WRAP)) as {
    unlockShell: (options: Record<string, unknown>) => string;
  };
  const html = wrap.unlockShell({
    title: "T",
    description: "",
    favicon: "🔒",
    format: "html",
    url: "http://x.test/a/A",
    ogImage: "http://x.test/og/A",
    brand: { name: "Open Artifacts", wordmark: "OPEN ARTIFACTS", tagline: "t" },
    branded: false,
    brandUrl: null,
    artifactId: "AAAAAAAAAAAA",
    comments: [],
    envelope,
    nonce: "bm9uY2U=",
    versions: [],
    currentVersion: 1,
    canManage: false,
    visibility: "public",
  });
  const oa = html.match(/const OA = \{[\s\S]*?\n\};/)?.[0];
  const fromB64 = html.match(/function fromB64\(s\)\{[^\n]*\}/)?.[0];
  const owner = html.match(
    /async function ownerDecrypt\(\)\{[\s\S]*?\n\}/,
  )?.[0];
  if (!oa || !fromB64 || !owner) throw new Error("unlock script not found");
  const context = {
    crypto: webcrypto,
    TextEncoder,
    TextDecoder,
    Uint8Array,
    atob,
    localStorage: { getItem: () => savedKey },
  };
  return runInNewContext(
    `${oa}\n${fromB64}\n${owner}\nownerDecrypt()`,
    context,
  ) as Promise<string | null>;
}

// Runs the browser's own oaHeaderKey() from the list page (src/wrap.ts).
export async function viewerHeaderKey(raw: string): Promise<string> {
  const wrap = (await import(WRAP)) as {
    directoryPage: (options: Record<string, unknown>) => string;
  };
  const html = wrap.directoryPage({
    brand: { name: "Open Artifacts", wordmark: "OPEN ARTIFACTS", tagline: "t" },
    branded: false,
    brandUrl: null,
    nonce: "bm9uY2U=",
  });
  const fn = html.match(/async function oaHeaderKey\(raw\)\{[\s\S]*?\n\}/)?.[0];
  if (!fn) throw new Error("oaHeaderKey not found");
  return runInNewContext(`${fn}\noaHeaderKey(${JSON.stringify(raw)})`, {
    crypto: webcrypto,
    TextEncoder,
    Uint8Array,
    String,
    btoa,
  }) as Promise<string>;
}

// Runs the list page's own openPassword() (src/wrap.ts directory script), so
// tests prove the CLI's ownerPassword opens in the real directory code.
export async function directoryOpenPassword(
  copy: { iv: string; data: string },
  savedKey: string | null,
): Promise<string> {
  const wrap = (await import(WRAP)) as {
    directoryPage: (options: Record<string, unknown>) => string;
  };
  const html = wrap.directoryPage({
    brand: { name: "Open Artifacts", wordmark: "OPEN ARTIFACTS", tagline: "t" },
    branded: false,
    brandUrl: null,
    nonce: "bm9uY2U=",
  });
  const fromB64 = html.match(/function fromB64\(s\)\{[^\n]*\}/)?.[0];
  const open = html.match(
    /async function openPassword\(copy\)\{[\s\S]*?\n {2}\}/,
  )?.[0];
  if (!fromB64 || !open) throw new Error("openPassword not found");
  return runInNewContext(
    `var pwKey=null;\n${fromB64}\n${open}\nopenPassword(${JSON.stringify(copy)})`,
    {
      crypto: webcrypto,
      TextEncoder,
      TextDecoder,
      Uint8Array,
      atob,
      localStorage: { getItem: () => savedKey },
    },
  ) as Promise<string>;
}

// Runs the password page's own passwordFromLink() (src/wrap.ts unlockShell)
// against a fake address bar: returns what it read and the URL left behind.
export async function unlockLinkPassword(
  hash: string,
): Promise<{ password: string | null; url: string }> {
  const wrap = (await import(WRAP)) as {
    unlockShell: (options: Record<string, unknown>) => string;
  };
  const html = wrap.unlockShell({
    title: "T",
    description: "",
    favicon: "🔒",
    format: "html",
    url: "http://x.test/a/A",
    ogImage: "http://x.test/og/A",
    brand: { name: "Open Artifacts", wordmark: "OPEN ARTIFACTS", tagline: "t" },
    branded: false,
    brandUrl: null,
    artifactId: "AAAAAAAAAAAA",
    comments: [],
    envelope: { salt: "AA==", iv: "AA==", iterations: 1000, ciphertext: "" },
    nonce: "bm9uY2U=",
    versions: [],
    currentVersion: 1,
    canManage: false,
    visibility: "public",
  });
  const fn = html.match(/function passwordFromLink\(\)\{[\s\S]*?\n\}/)?.[0];
  if (!fn) throw new Error("passwordFromLink not found");
  const location = { pathname: "/a/AAAAAAAAAAAA", search: "?v=2", hash };
  let url = `${location.pathname}${location.search}${hash}`;
  const history = {
    replaceState: (_s: unknown, _t: string, next: string) => {
      url = next;
    },
  };
  const password = runInNewContext(`${fn}\npasswordFromLink()`, {
    location,
    history,
    decodeURIComponent,
  }) as string | null;
  return { password, url };
}
