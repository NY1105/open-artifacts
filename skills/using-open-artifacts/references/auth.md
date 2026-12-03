# Authenticating to a hosted instance

An Open Artifacts instance is either **open** (anyone can create; optionally
gated by a `CREATE_TOKEN` - see `deployment.md`) or **hosted/SaaS** (requires
login). On a hosted instance your agent publishes *as you* by
authenticating once with `node "$ARTIFACT_CLI" login`, which stores a long-lived
`sk_` API key locally. The instance keeps only the key's hash, never the raw
key.

The CLI is `scripts/artifact.mjs` next to the skill's `SKILL.md`. Resolve that
directory as `SKILL_DIR`, set `ARTIFACT_CLI="$SKILL_DIR/scripts/artifact.mjs"`,
and run `node "$ARTIFACT_CLI" <command>` from the project root. Do not `cd`
into the skill directory for Recipe operations: the CLI resolves Recipes,
fragments, manifests, and watch globs against the current project root.

## What `node "$ARTIFACT_CLI" login` does

1. The CLI starts a local callback server on `127.0.0.1` and opens a browser
   to `<instance>/auth/google/login?cli=1&redirect_uri=http://127.0.0.1:<port>/callback`.
2. You sign in with Google on the instance. The instance mints a one-time
   code and redirects back to the local server.
3. The CLI exchanges that code at `POST /api/keys/exchange` for an `sk_` key,
   stored in `.artifacts/credentials.json` (gitignored).

`--provider google` goes straight to Google; omit it to land on the
instance's `/login` page and pick a provider. `--port` overrides the callback
port. The loopback `redirect_uri` is validated strictly
(`localhost`/`127.0.0.1`/`::1` only), so the key can't be exfiltrated to an
attacker's server.

## After login

`create`, `show`, `whoami`, and `live` use the stored `sk_` when a hosted
instance needs an account session. `update` and `delete` use the per-artifact
write token saved in `.artifacts/credentials.json`; logging in does not replace
that token. On a hosted instance, new artifacts default to **private**; set
`artifact.visibility` to `org` or `public` in the Recipe to share within your
org or with anyone who has the link. `node "$ARTIFACT_CLI" whoami` confirms
who you are logged in as; `node "$ARTIFACT_CLI" logout` clears the local key.

## Token precedence (gotcha)

The CLI picks the auth token in this order: `--token` flag >
`OPEN_ARTIFACTS_API_KEY` > the logged-in `sk_` (`credentials.json` `apiKey`)
> `OPEN_ARTIFACTS_TOKEN` > `config.json` `createToken`. The logged-in `sk_`
wins over `OPEN_ARTIFACTS_TOKEN` / `createToken` (which are CREATE_TOKEN-gate
secrets for self-hosted instances and would publish as anonymous on a hosted
instance). But `--token` or `OPEN_ARTIFACTS_API_KEY` still overrides `sk_` -
don't leave them set on a hosted instance unless you mean to.

A `sk_` is a long-lived credential. If one leaks, rotate by logging in again
from a clean machine and treating the old key as compromised (per-key
revocation is not yet exposed in the CLI).

## Secret hygiene

Never read, `cat`, inspect, or print `~/.config/open-artifacts/*`,
`.artifacts/config*.json`, `.artifacts/credentials.json`, or `OPEN_ARTIFACTS_*`
token/key environment variables. Run `node "$ARTIFACT_CLI" config` to check
whether an instance URL and credentials are configured without exposing any
token value, or `node "$ARTIFACT_CLI" whoami` on a hosted instance.
