# AuthService improvements, 27 Dec 2026

A performance and reliability pass: hot paths measured before and after with BenchmarkDotNet, two known limitations
closed with a transactional outbox (emails sent inline with no retry; audit events lost when MongoDB was down), and
a sessions (devices) API. Every change has tests; the architecture (Clean Architecture, SQL Server + MongoDB +
Redis) is unchanged. Redis-backed distributed rate limiting was considered and left for later (see the end).

## Numbers

| | Before (25 Dec, `f44f0df`) | After (27 Dec) |
|---|---|---|
| Tests | 247 (158 unit + 89 integration, 7 of them on real SQL Server + MongoDB) | **279** (179 unit + 100 integration, 8 of them on real SQL Server + MongoDB) |
| Result | all passed | all passed, 0 skipped |
| Line coverage | 93.5% | **94.0%** |
| Branch coverage | 80.7% | **81.8%** |
| Method coverage | 95.8% | **96.0%** |
| Build | 0 warnings (warnings are errors) | 0 warnings |

Coverage: `dotnet test --collect:"XPlat Code Coverage" --settings coverlet.runsettings` + ReportGenerator, with SQL
Server 2025 and MongoDB running locally (so the real-infrastructure tests ran too). Per assembly (line): Domain
98.0%, Application 93.6%, Api 93.2%, Infrastructure 93.7%.

Benchmarks (BenchmarkDotNet 0.15.8, in-process, 3 warm-up + 10 iterations, Release, Apple Silicon Mac, .NET
10.0.16). "InMemory" = SQLite in-memory + in-memory cache; "Real" = local Docker SQL Server 2025 + Redis 7 +
MongoDB. Mean per operation; "before" was measured on commit `f44f0df` with the same benchmark code:

| Operation | Stack | Before | After | Change |
|---|---|---:|---:|---|
| Validate access token (introspection path) | Real (Redis) | 691 us | 201 us | **3.4x faster** |
| Validate access token | InMemory | 19.8 us | 17.3 us | -13% |
| `GET /api/v1/users/me` (Bearer) | Real | 1,708 us | 1,093 us | **-36%** |
| `GET /api/v1/users/me` (Bearer) | InMemory | 263 us | 174 us | -34%, 182 -> 161 KB allocated |
| `POST /api/v1/auth/refresh` | Real | 3.47 ms | 3.09 ms | -11% |
| `POST /api/v1/auth/refresh` | InMemory | 1.10 ms | 0.89 ms | -19% |
| `GET /.well-known/jwks.json` | InMemory | 20.3 us | 13.5 us | -33% (plus 304 revalidation) |
| `GET /.well-known/openid-configuration` | InMemory | 16.8 us | 11.1 us | -34% |
| `POST /api/v1/auth/login` (PBKDF2 210k) | Real | 75.8 ms | 71.2 ms | -6% (Mongo insert left the request); 296 -> 508 KB allocated |
| `POST /api/v1/auth/login` (PBKDF2 210k) | InMemory | 65.3 ms | 64.6 ms | unchanged: PBKDF2-bound by design |

The JWKS/discovery numbers on the Real stack are in the same range (they touch no database); the table in README
section 12 lists both stacks. These are local before/after numbers, not production capacity figures.

## What changed and why

### 1. Benchmark suite first (`benchmarks/AuthService.Benchmarks`)

- **Problem:** no numbers. Any "optimization" would have been a guess.
- **Fix:** a BenchmarkDotNet project that hosts the real API with `WebApplicationFactory` (TestServer) and calls
  the hot endpoints over HTTP: JWKS, discovery, `/users/me` with a Bearer token, token validation (the
  introspection path), refresh rotation, and login with the real 210,000 PBKDF2 iterations. Each runs on SQLite +
  memory cache (CPU cost only) and on local SQL Server + Redis + MongoDB (real round trips; throw-away databases
  that are dropped afterwards).
- **Why this design:** the in-process toolchain avoids BenchmarkDotNet generating a separate project (which
  clashes with central package management and warnings-as-errors). Measuring through HTTP includes routing,
  authentication middleware and JSON, so the numbers reflect what a client sees.
- **Files:** `benchmarks/AuthService.Benchmarks/*`, `Directory.Packages.props`, `AuthService.sln`.

### 2. Revocation lookups run concurrently

- **Problem:** after the signature check, every authenticated request looked up the `jti` denylist, then the `sid`
  denylist, then the user's security stamp: three Redis round trips in a row.
- **Fix:** the three lookups are started together and awaited with `Task.WhenAll`. On the shared
  `ConnectionMultiplexer` they are pipelined, so the cost is about one round trip. Client tokens still only check
  the `jti`; a token without `jti` is still rejected without any lookup.
- **Why this design:** no change to the store or the key format, and the behaviour is identical (any one signal
  revokes). A single Lua script / MGET would need a custom Redis store instead of `IDistributedCache`.
- **Files:** `src/AuthService.Infrastructure/Tokens/JwtTokenService.cs` (`AccessTokenRevocationChecker`).
- **Tests:** `RevocationCheckerTests` (7 test cases): all three lookups are started before any completes (deterministic,
  with `TaskCompletionSource`), each signal alone revokes, no published stamp means not revoked, client tokens only
  check `jti`, no `jti` means rejected with no lookup.

### 3. Validation configuration built once per key snapshot

- **Problem:** JwtBearer asks its configuration manager for the signing keys on every request, and mine built a
  new `OpenIdConnectConfiguration` each time. Introspection built new `TokenValidationParameters` per call.
- **Fix:** both are cached and rebuilt only when the key store hands out a different key list (cache expiry or
  rotation), detected with a reference check.
- **Files:** `src/AuthService.Api/Security/JwtBearerSetup.cs`, `src/AuthService.Infrastructure/Tokens/JwtTokenService.cs`.
- **Tests:** `HttpCachingTests.Jwks_ETag_changes_after_key_rotation_and_tokens_from_the_new_key_validate` (tokens
  from the old and the new key both work after a rotation), plus the existing rotation tests.

### 4. JWKS and discovery: serialized once, ETag + 304

- **Problem:** both documents were rebuilt and serialized on every request, although they change only on key
  rotation (JWKS) or never (discovery). Every downstream service polls them.
- **Fix:** the JWKS JSON is built with `Utf8JsonWriter` once per key snapshot; discovery once per process. Both are
  served as bytes with `Cache-Control` and a strong `ETag` (hash of the bytes); a matching `If-None-Match` gets
  `304` with no body.
- **Files:** `src/AuthService.Infrastructure/Tokens/SigningKeyStore.cs` (`JwksDocument`),
  `src/AuthService.Api/Endpoints/WellKnownEndpoints.cs`.
- **Tests:** `HttpCachingTests` (4): ETag + 304 for both documents, a stale ETag gets the full body, the JWKS ETag
  changes after key rotation.

### 5. EF Core compiled queries and a no-tracking profile read

- **Fix:** compiled queries for user by id, user by normalized email (both with roles + permissions) and refresh
  token by hash; `/users/me` reads the user without change tracking (`FindByIdReadOnlyAsync`).
- **Bug found on the way:** a static compiled query keeps the executor of the provider it first ran on. The test
  suite runs SQLite and SQL Server in one process, and registration on SQL Server returned 500, but only when the
  SQLite tests ran first. `CompiledQuery<T>` now keeps one compiled query per provider name. The full suite runs
  both stores together, so this is covered.
- **Not done on purpose:** response compression. The responses are small and contain secrets; compressing secrets
  alongside attacker-influenced data over TLS is the BREACH pattern.
- **Files:** `src/AuthService.Infrastructure/Persistence/CompiledQuery.cs`, `Repositories.cs`,
  `src/AuthService.Application/Abstractions/Repositories.cs`, `src/AuthService.Application/Services/UserProfileService.cs`.

### 6. Transactional outbox + BackgroundService (emails and MongoDB audit events)

- **Problem:** two limitations from section 15 of the README. Emails were sent inline in the request: a slow SMTP
  server slowed the request, and a failed email was only logged, never retried. MongoDB audit events were inserted
  after the SQL commit: lost if the process died in between or MongoDB was down.
- **Fix:** `IOutbox.EnqueueEmail` and the MongoDB audit repository add rows to `outbox_messages` in the same EF Core
  `SaveChanges` as the change. After the commit the unit of work wakes `OutboxWorker` (a hosted `BackgroundService`),
  which runs `OutboxProcessor`:
  1. select due, unleased `Pending` messages (oldest first, index on `(Status, NextAttemptAtUtc)`);
  2. claim them with one atomic `UPDATE` that sets `LockedUntilUtc` and a `LockId` only on rows that are still free,
     then read back the rows with that `LockId` (safe with several instances; a crashed worker's lease runs out);
  3. deliver each through its handler inside a Polly pipeline (2 quick retries, exponential with jitter, then a
     per-try timeout);
  4. mark it `Processed` (payload cleared), or record the error and reschedule with exponential backoff (30 s, 1 min,
     2 min ... capped at 1 h); after 8 attempts it is parked as `Failed` and kept. Delivered rows are purged after
     7 days.
- **Security details:** the email payload contains one-time links whose tokens the database otherwise stores only
  as SHA-256 hashes, so it is encrypted with Data Protection and cleared after delivery. While touching
  registration I also closed a timing leak: registering an email that is already taken now pays for a dummy hash,
  like a real registration.
- **Why this design:** an outbox table in the same database needs no message broker and no distributed
  transaction; the lease needs no lock service. Delivery is at-least-once, so the MongoDB handler is idempotent (the
  audit event id is the document `_id`; a duplicate insert counts as done). An email can, rarely, be sent twice;
  that is documented as a limitation.
- **Migration:** `AddOutboxMessages` (new table and two indexes; nothing to backfill).
- **Files:** `src/AuthService.Domain/Outbox/OutboxMessage.cs`, `src/AuthService.Application/Abstractions/Outbox.cs`,
  `src/AuthService.Infrastructure/Outbox/*` (`OutboxOptions`, `OutboxWriter`, `OutboxSignal`, handlers,
  `OutboxProcessor`, `OutboxWorker`), `Persistence/Repositories.cs` (`UnitOfWork`), `EntityConfigurations.cs`,
  `AuthDbContext.cs`, `Auditing/MongoAuditLogRepository.cs`, `DependencyInjection.cs`,
  `src/AuthService.Application/Services/AccountService.cs`, `Migrations/20261226181305_AddOutboxMessages.cs`.
- **Tests:** `OutboxTests` (14 unit tests: saved with the registration and encrypted; nothing queued without a
  commit; processed and payload cleared; failure keeps registration working and is retried only after the backoff;
  dead letter after max attempts and not purged; a leased message is skipped until the lease runs out; unknown types
  parked; purge keeps recent and failed rows; duplicate registration burns the hash time; backoff maths for 5
  inputs). Integration: the real hosted worker delivers a verification email (`OutboxWorkerTests`); sign-in works
  while MongoDB is unreachable and the audit event waits in the outbox with its error and next attempt
  (`MongoDownTests`); on real MongoDB, delivering the same audit event twice stores one document.
- **Test harness:** the fast integration suite turns the hosted worker off and drains the outbox after each request
  (a startup filter), and the unit host drains after each scoped call, so email assertions stay deterministic.
  One test class runs the real worker.

### 7. Sessions (devices) API

- **Problem:** users could only "log out" or "log out everywhere"; no way to see where they are signed in or to
  sign out one lost device.
- **Fix:** `GET /api/v1/users/me/sessions` returns one entry per live refresh-token family (id, auth method,
  started, last active, expires, IP and user agent of the latest sign-in/refresh, `current`). `DELETE
  /api/v1/users/me/sessions/{id}` revokes that family and denylists its `sid`, so its access tokens stop at once;
  audited as `session.revoked`. Another user's id or an unknown id returns 404.
- **Why this design:** rotation keeps exactly one active token per family, so the data already existed; the query
  uses the existing `(UserId, ExpiresAtUtc)` index, no migration. Revocation reuses the logout path.
- **Files:** `src/AuthService.Application/Services/AuthenticationService.cs`, `src/AuthService.Api/Endpoints/UserEndpoints.cs`,
  `Dtos/Responses.cs` (`SessionResponse`), `Common/Errors.cs`, `Domain/Auditing/AuditLog.cs`, repository method
  `GetActiveSessionsAsync`.
- **Tests:** 4 integration tests (list + current flag + rotation keeps one session; signing out another device kills
  its refresh and access tokens only; another user's session is 404 and keeps working; 401 without a token) and 1
  unit test (audit event, `sid` denylisted, expired sessions disappear).

### 8. Documentation

- `README.md`: status numbers, feature rows 24-26, background worker in the architecture, Polly and BenchmarkDotNet
  in the tech stack, folder tree, `Outbox__*` settings, sessions curl examples, password-reset diagram through the
  outbox, new design decisions (outbox, measure-first, compiled queries per provider, sessions), ASVS V3/V7,
  scaling notes, testing numbers and a benchmark table, Q&A 39 updated and 49-53 added, limitations updated
  (two closed, at-least-once email and eventual audit reads added).
- `docs/CHANGE_HISTORY.md` (new): one running index of every pass, newest first.
- `docs/RESUME_SNIPPET.md`: updated with the new features and numbers.

## Considered and left for later

- **Redis-backed distributed rate limiting:** still per instance (in-memory). It needs a custom `RateLimiter`
  partition backed by Redis (atomic INCR + EXPIRE) and its own tests; left out to keep this pass finished and
  tested. The database lockout remains the global backstop.
- **Admin endpoints for failed outbox messages** (list / replay) and outbox metrics on a dashboard (the counters
  `authservice.outbox.delivered` and `authservice.outbox.failed_attempts` are already emitted).

## Commits (local only, nothing pushed)

1. `93c116a` Optimize token validation, JWKS/discovery and EF hot paths; add BenchmarkDotNet suite
2. `89c32c2` Transactional outbox + BackgroundService for emails and MongoDB audit events
3. `5d3cc4c` Add sessions (devices) API: list my sessions, sign out one
4. Docs: README, CHANGE_HISTORY, improvement log and resume snippet for the 27 Dec pass

## Talking points for the interview

1. "I measured before optimizing. A BenchmarkDotNet suite drives the real HTTP pipeline on SQLite and on real SQL
   Server + Redis + MongoDB. The biggest win was not clever code: three Redis lookups ran one after another, and
   running them concurrently took token validation from 691 to 201 microseconds."
2. "Login is about 64 ms and I left it there: that is PBKDF2 doing its job. Knowing what not to optimize matters."
3. "I replaced two dual writes with a transactional outbox. The email or audit event is a row in the same
   transaction; a BackgroundService delivers it with Polly retries, exponential backoff and a dead-letter state, and
   a lease in the database lets several instances share the work without double delivery."
4. "At-least-once delivery means idempotent handlers: the audit event id is the MongoDB `_id`, so a retry after a
   crash cannot create a duplicate."
5. "An optimization broke something: EF Core compiled queries bind to the first provider they run on. My suite runs
   SQLite and SQL Server together, so it showed up as a 500 on SQL Server only when SQLite tests ran first. One
   compiled query per provider fixed it."
6. "The sessions API came almost free from the data model: a refresh-token family is a session. Signing out a lost
   phone revokes the family and denylists its session id, so its current access token dies immediately."
7. "Numbers: 279 automated tests (8 on real SQL Server and MongoDB), 94.0% line coverage, 0 build warnings."
