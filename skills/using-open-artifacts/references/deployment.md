# Choosing and deploying an instance

The skill publishes to an **Open Artifacts instance** — a Cloudflare Worker
that stores content and serves pages. You need to point the skill at one.
Two ways to get an instance; pick based on your trust/storage needs.

## A — Self-host (full control)

Clone https://github.com/NY1105/open-artifacts, then from your clone:

```sh
pnpm install
npx wrangler d1 create open-artifacts          # put database_id into wrangler.jsonc
npx wrangler r2 bucket create open-artifacts-content
npx wrangler deploy
```

The schema initializes itself on first request — no migration step. Point
the skill at your instance:

```sh
export OPEN_ARTIFACTS_URL=https://open-artifacts.<your-subdomain>.workers.dev
```

- Content stays on your own Cloudflare account.
- To restrict who can create artifacts, set a create token and give it to
  trusted users:
  ```sh
  npx wrangler secret put CREATE_TOKEN
  ```
  Then clients set `OPEN_ARTIFACTS_TOKEN=<same value>` (or put
  `createToken` in `.artifacts/config.json`).
- Free tier comfortably covers personal/small-team use.
- Best for: sensitive content without password protection, team shared
  instances, long-term ownership.

## B — Team shared instance

One person deploys (mode A), optionally sets `CREATE_TOKEN`, and shares the
URL (and create token, if set) with the team. Everyone else just sets
`OPEN_ARTIFACTS_URL` (and `OPEN_ARTIFACTS_TOKEN` if gated). Updates are
still per-artifact: each artifact's write token lives in each user's
gitignored `.artifacts/credentials.json`.

## Optional deploy surfaces

The artifact format and CLI work without these features. A deployment may add
them independently:

- `OPEN_ARTIFACTS_WEB_FONTS=1` enables the `/fonts/*` proxy and allowlisted font
  CDNs. The artifact frame remains opaque; this flag does not add
  `allow-same-origin`.
- `LIVE_DO` enables the host's Live editor and the `/api/artifacts/:id/live*`
  routes. It requires a Durable Object binding for `LiveObject`; a normal
  self-hosted `wrangler.jsonc` without that binding keeps Live disabled.
- `OPEN_ARTIFACTS_HANDOFF=1` enables host-side webcam/microphone handoff
  recording and playback. It uses the existing R2 binding and does not require
  the Live Durable Object.

For local development with Live and owner permissions, use the repository's
`wrangler.dev.jsonc` (`wrangler dev -c wrangler.dev.jsonc`). A production
deployment should configure the Durable Object migration and authorization
explicitly rather than copying local-development shortcuts.

## Custom domain (canonical links)

By default every generated link (the API `url`, `og:url`, `og:image`) follows
the host the request arrived on, so a self-hosted instance's links stay on its
own domain with no configuration.

If you front the Worker with a custom domain (e.g.
`artifacts.nicholasyan.site`) and want links pinned to it — even when the Worker is also
reachable at `*.workers.dev` — set the `PUBLIC_URL` secret to that base URL:

```sh
npx wrangler secret put PUBLIC_URL      # e.g. https://artifacts.nicholasyan.site
```

Then route the domain to the Worker (Cloudflare dashboard → the Worker →
Settings → Domains & Routes → add a custom domain). Leave `PUBLIC_URL` unset
to keep the request-origin behavior.

## Raising the content cap (paid plans)

The content cap defaults to **4 MiB** — a deliberate free-tier envelope. On a
paid Cloudflare plan you can raise it by setting `MAX_CONTENT_MIB` (an integer
number of MiB) on the Worker:

Set it as a Worker var (not a secret — it is not sensitive):

```jsonc
// wrangler.jsonc
{ "vars": { "MAX_CONTENT_MIB": "12" } }
```

Or via the Cloudflare dashboard (Worker → Settings → Variables). Unset,
non-numeric (including partials like `12abc`), or `<= 0` keeps the 4 MiB
default. Set the **same** value in the client environment (`MAX_CONTENT_MIB=12`)
so the skill builder's output gate matches the service — otherwise a build the
CLI accepts could be rejected on publish. Raising it far past a few MiB is at
your own risk: the request body is buffered in Worker memory, so the real
ceiling is the Cloudflare Worker request-body / memory limit, not storage (R2
is effectively unbounded).

## Trust model summary

| Content sensitivity | Recommended mode |
| --- | --- |
| Personal / any sensitivity | A (self-host) |
| Sensitive, but `--password` encrypted | A or B — server only holds ciphertext |
| Team / org | B |

Password protection is **zero-knowledge**: the CLI encrypts locally
(PBKDF2-HMAC-SHA256 600k + AES-256-GCM), the server stores only
`{salt, iv, iterations, ciphertext}`, and the viewer decrypts in the
browser. The password never leaves the author's machine — so encrypted
artifacts stay confidential regardless of who operates the Worker.

## Config file

Instead of env vars, you can write `.artifacts/config.json` (project) or
`~/.config/open-artifacts/config.json` (global):

```json
{
  "apiUrl": "https://open-artifacts.<subdomain>.workers.dev",
  "createToken": "optional-create-token"
}
```

Keep any config file holding `createToken` private (`chmod 600`). Agents must
never read, `cat`, or print `~/.config/open-artifacts/*`,
`.artifacts/credentials.json`, or token environment variables — run
`node "$ARTIFACT_CLI" config` to verify setup safely without displaying secrets.

## Access keys

Pages with `visibility: "org"` open only with an access key of their group
(`org`); `visibility: "private"` opens only with the owner key. Public pages
are unchanged. A key is saved in the viewer's browser (localStorage on the
instance origin) and sent only in the `X-OA-Key` header. Keys never publish,
update, or delete.

Set up once (owner):

```sh
node "$ARTIFACT_CLI" keys owner-init     # owner key -> ~/.config/open-artifacts/owner-key (0600); prints its SHA-256
npx wrangler secret put OWNER_KEY_SHA256 # paste the SHA-256, then deploy
```

Then manage viewer keys (only the hash is sent; the value goes to a 0600 file
or the clipboard, never the terminal):

```sh
node "$ARTIFACT_CLI" keys create --group team --label "Anna laptop" [--out anna.key]
node "$ARTIFACT_CLI" keys create --pages <id>,<id> --label "Client" --expires 2027-01-31
node "$ARTIFACT_CLI" keys create --all --label "Reviewer"   # every page except private ones
node "$ARTIFACT_CLI" keys list
node "$ARTIFACT_CLI" keys revoke <id>    # stops on the next request
```

Every key is one record in D1 `access_keys`: SHA-256 hash, role, scope, label,
created, expires, revoked. Roles today are `owner` and `viewer`; `admin` and
`editor` are refused until they are defined. An expired or revoked key gets 401.

The owner key is never sent once it is moved. From it, HKDF-SHA256 (salt
`open-artifacts`) makes two separate keys: the header key `oah_…` (info
`oa-owner-header-v1`), which browsers and the CLI send in `X-OA-Key`, and the
wrap key (info `oa-owner-wrap-v1`) for password pages. A captured header
cannot open a password page.

`OWNER_KEY_SHA256` (SHA-256 of the raw owner key) is the owner until an owner
record exists. Move it once with `keys owner-migrate`: it writes a record for
the header key, sent with the raw key the secret still knows. After that the
raw key and the secret are refused. While the secret is the only owner, the
server refuses any other owner record; an owner key cannot expire; the last
owner key cannot be revoked. A browser that saved the raw owner key earlier
sends it once more after the move, then switches to the header key; to avoid
even that, clear this site's saved data in the browser and paste the key again.

`<instance>/a/` lists the pages a saved key opens (the owner key: every
page; a viewer key: the pages in its scope). Without a key it lists nothing.

The owner key also opens password pages. When the CLI that publishes a
password page holds the owner key, it stores `ownerWrap`: the page key,
encrypted with a key derived (HKDF) from the owner key. The owner's browser
decrypts the page itself; the server still holds only ciphertext. It also
stores `ownerPassword`: the password, encrypted with another key derived from
the owner key, so the owner can copy it from the directory (`/a/`). Only the
owner key's directory list carries it; the owner's browser decrypts it. For
pages published before this, run once (a dry run without `--apply`; prints only
ids and counts). Pass several files to cover every project; for each page the
saved password that opens its current version is used:

```sh
node "$ARTIFACT_CLI" keys wrap-passwords --credentials <project>/.artifacts/credentials.json[,<file>...] [--apply]
# every project under a folder:
node "$ARTIFACT_CLI" keys wrap-passwords --credentials "$(find <folder> -path '*/.artifacts/credentials.json' -not -path '*/node_modules/*' | paste -sd, -)"
```

A leaked owner key opens every page, including every password page. After a
new owner key, run `wrap-passwords` again.

Wrong keys are limited to 20 per minute per IP by the `KEY_LIMITER`
rate-limit binding in `wrangler.jsonc`. Viewer keys do not open
password-protected pages: they still need their password. A page cannot be both
key-gated and password-protected (a browser could never open it); the CLI and
the server refuse that pair.

The first `keys` command needs `--api <url>`; after the server accepts the
owner key, that host is recorded and used from then on. A project config or
`OPEN_ARTIFACTS_URL` never chooses it. Every CLI request
uses https (plain http only for localhost), never follows a redirect, and
refuses a URL with a user name in it.

The CLI never guesses which host a secret belongs to. A secret goes only to
the host recorded for it when it was made, or, if none is recorded, to the
host typed with `--api` on that command. Otherwise it refuses and says so.
- A `createToken` (global or project config): the `apiUrl` in the same file.
- `OPEN_ARTIFACTS_TOKEN` / `_API_KEY`: `--api`, else `OPEN_ARTIFACTS_URL`
  (which must name the global config's host when one is set).
- `--token`: only with `--api`.
- The `sk_` login key, write tokens and channel tokens in
  `.artifacts/credentials.json`: the host saved in `hosts` once that host
  accepted them. **An old credentials.json (no `hosts`) needs `--api <host>`
  once**; the host is saved only after the server answers with success.
- The owner key: `~/.config/open-artifacts/owner-key-host`, written after the
  first accepted `keys` call; the first call needs `--api <url>`.
A recorded host always wins: `--api` cannot send that secret anywhere else.
