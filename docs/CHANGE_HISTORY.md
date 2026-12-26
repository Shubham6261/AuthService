# AuthService change history

One running index of every change pass, newest first: what changed, why, the before/after numbers and the commits.
Each pass that has its own detailed write-up links to it. **Future passes add a new section at the top** (and a
`docs/IMPROVEMENTS_<date>.md` file for the details).

| Date | Pass | Tests | Line coverage | Details |
|---|---|---|---|---|
| 27 Dec 2026 | Performance (measured) + transactional outbox + sessions API | 247 -> 279 | 93.5% -> 94.0% | [IMPROVEMENTS_2026-12-27.md](IMPROVEMENTS_2026-12-27.md) |
| 25 Dec 2026 | Security hardening | 239 -> 247 | 93.3% -> 93.5% | [IMPROVEMENTS_2026-12-25.md](IMPROVEMENTS_2026-12-25.md) |
| 11 Dec 2026 | Initial build, then SQL Server + MongoDB | 232 -> 239 | 93.3% | commit messages + README |

---

## 27 Dec 2026: performance, transactional outbox, sessions API

Details: [IMPROVEMENTS_2026-12-27.md](IMPROVEMENTS_2026-12-27.md)

| What changed | Why |
|---|---|
| BenchmarkDotNet suite over the real HTTP pipeline (`benchmarks/`), on SQLite + memory and on local SQL Server + Redis + MongoDB | Measure first; optimize only what the numbers show |
| jti / sid / security-stamp revocation lookups run concurrently (pipelined on the Redis multiplexer) | Three sequential Redis round trips on every authenticated request |
| JwtBearer configuration and introspection `TokenValidationParameters` built once per signing-key snapshot | They were rebuilt on every request |
| JWKS and discovery serialized once, served as bytes with a strong `ETag`; `If-None-Match` gives `304` | Rebuilt per request although they change only on key rotation; downstream services poll them |
| EF Core compiled queries (user by id/email, refresh token by hash), one per database provider; no-tracking profile read | Cut per-query overhead on login/refresh/profile. Per provider because a compiled query binds to the first provider it runs on (found as a 500 on SQL Server when SQLite tests ran first) |
| Transactional outbox (`outbox_messages`) + `OutboxWorker` BackgroundService: lease-based claims, Polly retries + timeout, exponential backoff, dead letter, purge; encrypted email payloads; idempotent MongoDB writes | Closed two limitations: emails were sent inline with no retry, and audit events were lost if MongoDB was down or the process died after the SQL commit |
| Registering an already-used email burns the same hashing time | Timing difference revealed which emails were registered |
| Sessions API: `GET /api/v1/users/me/sessions`, `DELETE /api/v1/users/me/sessions/{id}` | Users could not see their devices or sign out a single lost one |
| Not done on purpose: response compression (BREACH risk with secrets in responses); Redis distributed rate limiting (left for a later pass) | Keep the pass finished and tested |

| Benchmark (mean) | Before | After |
|---|---:|---:|
| Validate access token, real Redis | 691 us | 201 us |
| `GET /api/v1/users/me`, SQL Server + Redis | 1,708 us | 1,093 us |
| `POST /api/v1/auth/refresh`, SQL Server + Redis | 3.47 ms | 3.09 ms |
| `GET /.well-known/jwks.json` (InMemory) | 20.3 us | 13.5 us |
| `POST /api/v1/auth/login`, SQL Server + Redis + MongoDB (PBKDF2-bound) | 75.8 ms | 71.2 ms |

| | Before | After |
|---|---|---|
| Tests | 247 (158 unit + 89 integration, 7 real-infra) | 279 (179 unit + 100 integration, 8 real-infra) |
| Line / branch / method coverage | 93.5% / 80.7% / 95.8% | 94.0% / 81.8% / 96.0% |

Commits: `93c116a` (benchmarks + hot paths), `89c32c2` (outbox), `5d3cc4c` (sessions API), plus the docs commit
"Docs: 27 Dec pass ...".

---

## 25 Dec 2026: security hardening pass

Details: [IMPROVEMENTS_2026-12-25.md](IMPROVEMENTS_2026-12-25.md)

| What changed | Why |
|---|---|
| Absolute 30-day session lifetime on refresh-token families (`SessionStartedAtUtc`, migration with backfill) | Rotating refresh tokens let a session refreshed every few days live forever; a stolen, refreshed token never died |
| Wrong TOTP codes on the MFA step-up endpoints (disable MFA, new recovery codes) count towards the lockout; `403 mfa.locked` | A stolen access token could brute-force the 6-digit code and switch MFA off |
| Per-email rate-limit middleware reads at most 16 KB whether or not `Content-Length` is set; 413 above that | Chunked or padded bodies skipped the per-email limit completely |
| README: hardening notes, AI-assisted workflow section, Q&A 46-48 | Keep the design reasoning and trade-offs written down |

| | Before | After |
|---|---|---|
| Tests | 239 | 247 (158 unit + 89 integration, 7 on real SQL Server + MongoDB) |
| Line / branch coverage | 93.3% / 80.0% | 93.5% / 80.7% |

Commits: `c6089b2`, `46e36b8`, `be439cf`, `a6fa453`, `f44f0df`.

---

## 11 Dec 2026: initial build

Details: the commit messages below and the README (sections 1-14). No separate improvements file for this pass.

| What was built | Why |
|---|---|
| Clean Architecture .NET 10 auth service: RS256 JWT access tokens, rotating hashed refresh tokens with reuse detection, Redis-backed revocation (jti/sid denylist, security stamp), TOTP MFA with recovery codes, Google/GitHub login (PKCE + state), client credentials, RFC 7662 introspection, RFC 7009 revocation, RBAC, lockout, rate limiting, OIDC discovery/JWKS with key rotation, audit log, Serilog, OpenTelemetry, health checks, Docker, CI, deploy scripts | A production-style auth service to learn and demonstrate the real-world concerns (token theft, enumeration, brute force, key rotation, horizontal scaling) |
| Switched from PostgreSQL to SQL Server + MongoDB (polyglot persistence): SQL Server for users/tokens/keys, MongoDB for the audit trail (indexes + TTL), `run-local.sh`, 7 real-infrastructure tests | Relational data needs transactions and unique constraints; append-only, high-volume audit events fit a document store with automatic expiry |

| | Result |
|---|---|
| Tests | 232 after the first commit; 239 after the SQL Server + MongoDB switch |
| Line coverage | 93.3% |

Commits: `713af0a` (initial service), `f8e49d8` (SQL Server + MongoDB, local run script).
