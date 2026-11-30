# Page state (`oa.db`)

A published page cannot use `localStorage` (opaque-origin sandbox). When a
page must keep data across reloads or share it between viewers (a checklist
tick, a form answer, a vote), opt in to server-stored state.

## Opt in

Set `artifact.state` in the Recipe. It says who may **write**; anyone who can
open the page may **read**.

| `state` | Writers |
| --- | --- |
| `"owner"` | the page's write token (the CLI) and the owner key |
| `"keys"` | also viewer keys whose scope opens the page |
| `"public"` | also every visitor who can open the page |
| `"off"` | turns state off (docs stay in the database until the page is deleted) |

Leaving `state` out of a later Recipe keeps the page's current mode.
**Password pages cannot have state** (the server only holds their
ciphertext); a password publish with `state` is refused.

## Page API

`oa.db` exists before the page's own scripts run.

```js
const doc = await oa.db.get("todo.1");          // { key, value, version, updatedAt } | null
const docs = await oa.db.list({ prefix: "todo." });
const saved = await oa.db.set("todo.1", { done: true });          // last write wins
await oa.db.set("todo.1", { done: false }, { ifVersion: saved.version }); // or throws
await oa.db.set("todo.new", {}, { ifVersion: 0 });                 // create only
await oa.db.delete("todo.1", { ifVersion: 3 });
const stop = oa.db.onChange((changes) => {
  // [{ key, value, version, updatedAt }] or { key, deleted: true }
});
```

- A failed call rejects with an `Error`; `err.status` is the HTTP status. On a
  version mismatch `err.conflict` is true and `err.current` is the doc now
  stored (or `null`). Re-read, merge, and retry.
- Keys: 1-128 characters of `A-Z a-z 0-9 . _ : -`. Values: any JSON, at most
  64 KiB. At most 500 docs per page. Visitors may write 60 times a minute.
- `onChange` reports changes made by others: the viewer checks every 30
  seconds while the tab is visible, and again when the tab becomes visible.
  Writes from this tab are not echoed back.
- Without a viewer (a page opened outside the instance, or a password page)
  calls reject after 15 seconds; keep a working in-memory fallback.

## From the CLI

The CLI signs with the page's write token from `.artifacts/credentials.json`:

```sh
node "$ARTIFACT_CLI" state list <id> [--prefix todo.]
node "$ARTIFACT_CLI" state get <id> <key>
node "$ARTIFACT_CLI" state set <id> <key> --data '{"done":true}' [--if-version 2]
node "$ARTIFACT_CLI" state set <id> <key> --data @value.json
node "$ARTIFACT_CLI" state delete <id> <key> [--if-version 2]
```
