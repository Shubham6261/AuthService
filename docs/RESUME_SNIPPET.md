# Resume snippet: AuthService (personal project)

Draft bullets that describe only what is implemented and covered by automated tests in this repository
(numbers from the latest local run: 232 tests passing, 93.3% line coverage). Not yet deployed; add a live URL
only after deployment.

**AuthService: authentication microservice** | C#, .NET 10, ASP.NET Core, EF Core, PostgreSQL, Redis, xUnit

- Built a stateless authentication microservice in .NET 10 (Clean Architecture) issuing RS256-signed JWT access
  tokens with rotating, hashed refresh tokens and reuse detection, a Redis-backed revocation layer (jti/session
  denylist and security stamps), and OIDC discovery/JWKS with zero-downtime signing-key rotation.
- Implemented TOTP MFA with hashed recovery codes, Google/GitHub login (OAuth 2.0 authorization code with PKCE and
  state), client-credentials and RFC 7662 introspection for service-to-service auth, permission-based RBAC, account
  lockout with anti-enumeration responses, and per-IP/per-email rate limiting.
- Wrote 232 automated tests (153 unit, 79 integration with WebApplicationFactory and in-memory SQLite, no Docker
  needed) reaching 93.3% line coverage; added Serilog JSON logging, OpenTelemetry, health checks, a multi-stage
  non-root Docker image and a GitHub Actions CI pipeline.
