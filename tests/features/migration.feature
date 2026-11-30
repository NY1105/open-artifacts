Feature: In-place schema migration
  As an operator upgrading a long-running instance
  I want new metadata columns to be added and backfilled automatically
  So that artifacts published before the upgrade keep working with full metadata

  # SCHEMA is the full current shape for fresh DBs. MIGRATIONS ALTERs every
  # column added after v1 so existing DBs catch up. New columns must land in
  # BOTH — a SCHEMA-only column never reaches production DBs; a MIGRATIONS-only
  # column leaves fresh installs depending on an ALTER whose real failures used
  # to be memoized as success (#33).

  Scenario: Version metadata columns are backfilled from the parent artifact
    Given a database created before versions carried title, description, favicon, format, and encrypted columns
    And an artifact with version rows stored under that old schema
    When any request touches the store after the upgrade
    Then the version history reports the artifact's title, favicon, and format for the old rows

  Scenario: A pre-existing database gains every column the current schema declares
    Given a database created at the v1 schema (comments without anchor, delete_token_hash, or done)
    When ensureSchema runs against it
    Then every column SCHEMA declares on comments exists
    And every column MIGRATIONS adds to comments exists

  Scenario: A genuinely failed migration is retried, not memoized as success
    Given a migration that fails for an unexpected reason
    When a later request calls ensureSchema on the same database
    Then the migration is attempted again

  # Workers isolates serve many requests. A request that awaits a Promise
  # another request started can hang forever if that other request is gone,
  # which took artifacts.nicholasyan.site down on every D1 route (2026-10-26).

  Scenario: A stalled schema setup in one request never blocks another
    Given one request started schema setup and that setup never finishes
    When a second request on the same isolate touches the store
    Then the second request completes on its own

  Scenario: An up-to-date database skips the migration list
    Given a database whose schema already matches the current SCHEMA and MIGRATIONS
    When a fresh isolate touches the store
    Then schema setup costs a single query instead of the full migration list
