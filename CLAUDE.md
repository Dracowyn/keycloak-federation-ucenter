# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A **Keycloak User Storage Provider (SPI) plugin** that federates users from a Discuz!/UCenter MySQL database into Keycloak. On first login with a Discuz account, the plugin looks the user up in UCenter, validates the legacy password, and just-in-time migrates a minimal profile (username, email, password, UCenter uid, optionally phone) into Keycloak's local storage. Compatible with Discuz!X3.4 (UCenter < 1.7.0) and Discuz!X3.5 (UCenter ≥ 1.7.0).

There is no application to run — the deliverable is a single JAR dropped into a running Keycloak.

## Build & deploy

```bash
mvn package          # builds target/keycloak-federation-ucenter-<version>.jar (thin jar)
```

Deploy: copy the JAR into Keycloak's `providers/` directory, restart Keycloak, then add a **User Federation → ucenter** provider in the admin console and fill in the UCenter DB connection.

There are JUnit 5 pure-function unit tests in `src/test` (PhoneNumberUtilsTest, UCenterUtilsTest); `mvn package` / `mvn test` will execute them. No lint config or CI in this repo — do not invent commands for them.

### Dependency model (important)

The build produces a **thin JAR**. Every Keycloak dependency is `provided` scope, and the MySQL JDBC driver (`com.mysql.cj.jdbc.Driver`, loaded via `Class.forName` in [DbConnectionManager.java](src/main/java/cn/isekai/keycloak/federation/ucenter/DbConnectionManager.java)) is **not bundled** — it must be supplied by the Keycloak runtime at load time. Adding a runtime library means either relying on Keycloak shipping it or bundling it yourself (the `maven-assembly-plugin` is declared in `pluginManagement` but has **no execution bound**, so `jar-with-dependencies` is not produced by default).

- Java 17, Keycloak 26.5.2 (see `pom.xml` properties). README notes it was tested against Keycloak 23.x but is expected to work 17→latest.

## Architecture

Keycloak discovers the plugin through the SPI registration file
[META-INF/services/org.keycloak.storage.UserStorageProviderFactory](src/main/resources/META-INF/services/org.keycloak.storage.UserStorageProviderFactory),
which names the factory. Everything flows from there:

- **UCenterFederationProviderFactory** — provider id `"ucenter"`. Declares the admin-console config fields (`jdbc-url`, `db-user`, `db-pass`, `table-prefix`, `full-sync`, `ucenter-170`, `phone-number-enabled`, `phone-number-verified`, `email-verified`) and constructs a provider per session.
- **UCenterFederationProvider** — the core. Implements `UserLookupProvider` (lookup by username/email/id), `CredentialInputValidator` (`isValid`), and `CredentialInputUpdater` (`updateCredential`). All UCenter reads/writes go through raw JDBC `PreparedStatement`s against the `<prefix>members` table.
- **UserData** (`model/`) extends `AbstractUserAdapterFederatedStorage`. Holds a UCenter row and owns the **just-in-time migration**: `getLocalUser()` creates the local Keycloak user on first login, sets `federationLink`, and stores the origin uid in the `ucenter-uid` attribute.
- **UCenterConfig** — thin typed wrapper over the component config map. `getTable(name)` applies the table prefix.
- **DbConnectionManager** — hand-rolled connection pool with Semaphore-based concurrency control (max 10 concurrent checkouts, 10-second timeout returning null on timeout). Pool instances are cached by `jdbcUrl+dbUser+password` SHA-256 digest in a static `ConcurrentHashMap`. Factory hooks (`onUpdate`, `preRemove`, `close`) destroy the corresponding pool. UCenter version detection is cached by table prefix; detection failures are not cached and will retry on next probe. Contract: always call `releaseConnection(conn)` in a `finally` block, mirroring existing methods.
- **UCenterUtils** / **BCrypt** — password hashing. `BCrypt` is vendored jBCrypt (do not "modernize" it).

### The two password schemes (the crux of the plugin)

UCenter stores passwords two different ways, and the code branches on the **`ucenter-170` flag** and on **whether `salt` is empty**:

- **Legacy (UCenter < 1.7.0 / Discuz!X3.4):** salt is present. Hash = `md5(md5(password) + salt)`. See `UCenterUtils.makeHash` / `makeSalt`.
- **UCenter 1.7.0+ (Discuz!X3.5):** salt column is empty. Hash = BCrypt. UserData decides at validation time: **empty salt → BCrypt path, non-empty salt → MD5 path** (`UserData.validatePassword`). Defensively handles malformed hashes: if salt is empty but hash does not start with `"$2"` (e.g., legacy 32-char MD5 or empty string in dirty data), returns false instead of throwing.

When adding UCenter-version-specific behavior (e.g. the `secmobicc`/`secmobile` phone columns that only exist in 1.7.0+), gate it behind `config.getUcenter170()` exactly as `getUser` and `updateCredential` already do — those columns do not exist in older schemas and will throw if selected unconditionally.

### full-sync vs one-time migration

The `full-sync` config flag changes the direction of sync:

- **Off (default):** one-way, one-time. UCenter password only validates a user that has **no** local credential yet; after the first successful login the local Keycloak credential is authoritative and UCenter is never written to.
- **On:** bidirectional. `isValid` re-validates against UCenter, establishes a local credential on first login, and refreshes the local credential when it drifts from UCenter. `updateCredential` writes new password hashes **back** into the UCenter `members` table (using the scheme matching `ucenter-170`) then returns false, allowing Keycloak to continue its own PasswordCredentialProvider logic — achieving UCenter + local dual-write.

## Conventions

- Code comments and git commit messages are written in **Chinese**; commits follow Conventional Commits (`feat:`, `fix:`, `docs:`, …). Match this when committing.
- SQL uses parameterized `PreparedStatement`s; keep it that way. Note the table/column **identifiers** are interpolated (`findBy`, table name) — these come from config, not end-user input, so keep any new interpolated identifiers config-derived, never request-derived.
