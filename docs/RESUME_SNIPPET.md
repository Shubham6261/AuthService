# Resume snippet: AuthService (personal project)

Draft bullets that describe only what is implemented and covered by automated tests in this repository
(numbers from the latest local run: 247 tests passing, 93.5% line coverage; 25 Dec 2026). Not yet deployed; add a live URL
only after deployment.

**AuthService: authentication microservice** | C#, .NET 10, ASP.NET Core, EF Core, SQL Server, MongoDB, Redis, xUnit

- Built a stateless authentication microservice in .NET 10 (Clean Architecture) issuing RS256-signed JWT access
  tokens with rotating, hashed refresh tokens and reuse detection, a Redis-backed revocation layer (jti/session
  denylist and security stamps), and OIDC discovery/JWKS with zero-downtime signing-key rotation.
- Implemented TOTP MFA with hashed recovery codes, Google/GitHub login (OAuth 2.0 authorization code with PKCE and
  state), client-credentials and RFC 7662 introspection for service-to-service auth, permission-based RBAC, account
  lockout with anti-enumeration responses, and per-IP/per-email rate limiting.
- Used polyglot persistence: SQL Server (EF Core migrations) as the source of truth for users, roles and tokens,
  and MongoDB for the security audit trail (written after the SQL commit, indexed by user/event type, TTL retention).
- Wrote 247 automated tests (158 unit, 82 fast integration tests with WebApplicationFactory and in-memory SQLite,
  plus 7 end-to-end tests against real SQL Server and MongoDB that skip when they are unavailable), reaching 93.5%
  line coverage; added Serilog JSON logging, OpenTelemetry, health checks, a multi-stage
  non-root Docker image and a GitHub Actions CI pipeline.
