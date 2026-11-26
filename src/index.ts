import { createApp } from "./app";
import { devAuthorizer } from "./dev-authorizer";
import { keyAuthorizer } from "./keys";

// LiveObject Durable Object (src/live-do.ts) - re-exported from the engine
// barrel so a SaaS deploy (e.g. coda0) that binds LIVE_DO in wrangler.jsonc
// can satisfy wrangler's "exported from your entrypoint" requirement without
// importing the class directly. Self-host deploys that don't bind LIVE_DO
// never reference this export; tree-shaking drops it.
export { LiveObject } from "./live-do";

// devAuthorizer grants owner perms only when DEV_AUTHORIZER=1 (local .dev.vars);
// otherwise it delegates to defaultAuthorizer, so this is a no-op in any deploy
// that lacks the flag. Lets `pnpm dev` show the Live/Handoff toggles locally.
// keyAuthorizer adds access keys (src/keys.ts) on top: "org"/"private" pages
// open only with an X-OA-Key header; public pages and writes are unchanged.
export default createApp(keyAuthorizer(devAuthorizer));
