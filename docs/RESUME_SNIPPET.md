# Resume snippet: AuthService (personal project)

Draft bullets that describe only what is implemented and covered by automated tests in this repository
(numbers from the latest local run: 279 tests passing, 94.0% line coverage; 27 Dec 2026). Benchmark numbers are
local before/after measurements (BenchmarkDotNet, local Docker SQL Server + Redis + MongoDB), not production
figures. Not yet deployed; add a live URL only after deployment.

**AuthService: authentication microservice** | C#, .NET 10, ASP.NET Core, EF Core, SQL Server, MongoDB, Redis, xUnit

- Built a stateless authentication microservice in .NET 10 (Clean Architecture) issuing RS256-signed JWT access
  tokens with rotating, hashed refresh tokens and reuse detection, a Redis-backed revocation layer (jti/session
  denylist and security stamps), OIDC discovery/JWKS with zero-downtime signing-key rotation, and a sessions API
  that lets users list their devices and sign out any one of them.
- Implemented TOTP MFA with hashed recovery codes, Google/GitHub login (OAuth 2.0 authorization code with PKCE and
  state), client-credentials and RFC 7662 introspection for service-to-service auth, permission-based RBAC, account
  lockout with anti-enumeration responses, and per-IP/per-email rate limiting.
- Added a transactional outbox with a BackgroundService worker (lease-based claims safe across instances, Polly
  retries, exponential backoff, dead-letter state) so verification/reset emails and MongoDB audit events are saved
  in the same EF Core transaction and delivered reliably, with idempotent MongoDB writes.
- Profiled hot paths with BenchmarkDotNet and cut access-token validation from 691 to 201 microseconds against
  Redis (pipelined revocation lookups) and the authenticated profile call by 36%, using cached validation
  configuration, pre-serialized JWKS with ETag/304, and EF Core compiled queries.
- Used polyglot persistence: SQL Server (EF Core migrations) as the source of truth for users, roles and tokens,
  and MongoDB for the security audit trail (indexed by user/event type, TTL retention).
- Wrote 279 automated tests (179 unit, 92 fast integration tests with WebApplicationFactory and in-memory SQLite,
  plus 8 end-to-end tests against real SQL Server and MongoDB that skip when they are unavailable), reaching 94.0%
  line coverage; added Serilog JSON logging, OpenTelemetry, health checks, a multi-stage non-root Docker image and
  a GitHub Actions CI pipeline.

One-line versions:

- Cut JWT validation latency 3.4x (691 to 201 us against Redis) by pipelining revocation lookups, measured with
  BenchmarkDotNet.
- Replaced inline email sending and post-commit MongoDB writes with a transactional outbox and BackgroundService
  (Polly retries, exponential backoff, idempotent delivery).
- 279 automated tests at 94.0% line coverage, including end-to-end tests on real SQL Server and MongoDB.
