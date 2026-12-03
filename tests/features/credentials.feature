Feature: Credentials file mode hardening
  As a user persisting artifact encryption passwords on disk
  I want the credentials file written with restrictive permissions
  So that no other OS user on the machine can read my write tokens or passwords

  Scenario: create with --password writes credentials.json as 0600
    Given a Recipe encrypted with a named password credential
    When I run create with the password in the environment
    Then the publish succeeds
    And .artifacts/credentials.json exists with file mode 0o600 on Unix

  Scenario: a pre-existing 0644 credentials.json is migrated to 0600 on load
    Given a credentials.json written with mode 0o644 by an older CLI version
    When I run any command that loads credentials
    Then the file mode is tightened to 0o600

  # mutateCredentials re-reads before write so a concurrent token survives.
  # Encrypted migrate must also resolve the stored password after its GET —
  # a dangling pre-network `credentials` binding crashes that path (#38).
  Scenario: Migrating an encrypted legacy artifact uses the stored password
    Given a legacy encrypted artifact with its password in credentials.json
    When I run migrate for that artifact
    Then the Recipe is written without a ReferenceError
    And the stored password is copied into namedPasswords

  Scenario: Update re-reads credentials before writing a password back
    Given an encrypted Recipe already published
    And another process writes a token into credentials.json during the PUT
    When I run update for that artifact
    Then the concurrent token is still present after the update

  Scenario: Inspecting CLI configuration never prints secret values
    Given ~/.config/open-artifacts/config.json holds an apiUrl and createToken
    And ~/.config/open-artifacts/owner-key holds an owner key
    When I run "artifact.mjs config"
    Then stdout reports the resolved apiUrl and that auth and ownerKey are configured
    And neither stdout nor stderr contains the createToken, owner key, or any stored secret

  Scenario: Tokens and keys are redacted from CLI error and failure paths
    Given a createToken, API key, write token, or owner key is configured
    When a CLI request fails with 401, 500, redirect, network error, or invalid arguments whose payload echoes a secret
    Then the command exits non-zero
    And neither stdout nor stderr contains the raw token, owner key, derived owner header key, or password
