# AuthService: Authentication Microservice (.NET 10)

A production-style authentication and authorization microservice written in C# on **.NET 10 / ASP.NET Core 10**.
It handles registration, login, MFA, token issuing and revocation for other services, and publishes its public keys
so those services can check tokens on their own.

Author: **Shubham Sharma**. License: MIT.

> Status: code complete, **290 automated tests passing (179 unit + 111 integration, of which 11 run against a real
> SQL Server 2025, MongoDB 8 and Redis 7, in CI too through Testcontainers), 94.6% line coverage, 82.2% branch
> coverage**, build has 0 warnings with warnings-as-errors. Hot paths are benchmarked with BenchmarkDotNet and the
> service is load-tested with k6 (section 12). Runs locally with `./run-local.sh` on SQL Server + MongoDB. Not
> deployed yet; the `deploy/` folder holds ready-to-use (but so far unused) scripts for an Ubuntu VM and a Helm chart.

**Polyglot persistence:** SQL Server is the source of truth for users, roles, refresh tokens, signing keys and the
Data Protection key ring (relational, transactional, unique constraints). MongoDB stores the security audit trail
(append-only, high volume, flexible details, automatic expiry with a TTL index). Redis (optional) holds the token
denylist and, when `RateLimiting:Store=Redis`, the rate-limit counters shared by every instance.

Every change pass is listed, newest first, with what changed, why, numbers and commits in
[docs/CHANGE_HISTORY.md](docs/CHANGE_HISTORY.md).

---

## Table of contents

1. [What it does](#1-what-it-does)
2. [Architecture](#2-architecture)
3. [Tech stack](#3-tech-stack)
4. [Folder structure](#4-folder-structure)
5. [Run it locally](#5-run-it-locally)
6. [Configuration](#6-configuration)
7. [API reference with curl](#7-api-reference-with-curl)
8. [How the main flows work (sequence diagrams)](#8-how-the-main-flows-work)
9. [Design decisions and trade-offs](#9-design-decisions-and-trade-offs)
10. [Security checklist (OWASP ASVS highlights)](#10-security-checklist-owasp-asvs-highlights)
11. [Scaling story](#11-scaling-story)
12. [Testing](#12-testing)
13. [Deployment (Azure Ubuntu VM + nginx + TLS)](#13-deployment-azure-ubuntu-vm--nginx--tls)
14. [Interview Q&A](#14-interview-qa)
15. [Known limitations and future improvements](#15-known-limitations-and-future-improvements)
16. [How I used AI coding agents (Claude Code) to build this](#16-how-i-used-ai-coding-agents-claude-code-to-build-this)

---

## 1. What it does

| # | Feature | How (short) |
|---|---------|-------------|
| 1 | Registration | Email + password, password policy (length, character classes, built-in common/breached list, "no email inside password") |
| 2 | Password hashing | ASP.NET Core Identity `PasswordHasher` = PBKDF2-HMAC-SHA512, 210,000 iterations, random salt; auto re-hash on login when parameters change |
| 3 | Email verification | Single-use, 24 h, random token; only its SHA-256 hash is stored; console sender (dev) or SMTP (MailKit), delivered through the transactional outbox (row 25) |
| 4 | Login | Short-lived **RS256 JWT** access token (15 min) + opaque **refresh token** (7 days, stored hashed) |
| 5 | Refresh rotation + reuse detection | Every refresh consumes the old token; replaying a used token revokes the whole session ("token family"). Sliding 7-day window plus an **absolute 30-day session lifetime** |
| 6 | Logout / logout everywhere | Revokes the session's refresh tokens, denylists the access token (`jti`) and the session (`sid`) |
| 7 | Access-token revocation | Redis (or in-memory) denylist of `jti`/`sid` + per-user **security stamp** checked on every request |
| 8 | Forgot / reset password | Single-use 30 min hashed token; reset revokes every session and unlocks the account |
| 9 | Change password | Needs the current password; ends every session |
| 10 | MFA (TOTP, RFC 6238) | Enroll, confirm, login challenge, disable; 10 hashed recovery codes; replay protection; secret encrypted at rest; wrong codes (login and step-up: disable, new recovery codes) count towards the account lockout |
| 11 | Account lockout | 5 failures (configurable), exponential cooldown (1, 2, 4... min, capped); generic errors so emails can't be enumerated |
| 12 | RBAC | Roles hold permissions; endpoints require permissions via policies; admin API to list/lock/unlock users and assign/remove roles |
| 13 | Google & GitHub login | OAuth 2.0 authorization code + **PKCE** + **state** via ASP.NET Core handlers; links or creates the local user, then issues our own tokens |
| 14 | OIDC discovery + JWKS | `/.well-known/openid-configuration` and `/.well-known/jwks.json` with `kid`; key rotation keeps old keys published; both documents are serialized once and served with a strong `ETag` (`If-None-Match` gives `304`) |
| 15 | Introspection + userinfo | RFC 7662 `/oauth/introspect` (client-authenticated) and `/api/v1/users/me` |
| 16 | Client credentials | `/oauth/token` with `client_credentials` and `refresh_token`; machine clients with hashed secrets; `password` grant deliberately refused |
| 17 | Rate limiting | Built-in ASP.NET Core RateLimiter: global per IP + per-IP and per-email limits on login/register/forgot-password/token/MFA step-up; the email is read from the body with or without `Content-Length` (chunked), and bodies over 16 KB on these endpoints get 413. Counters in memory (default) or **in Redis, shared by all instances** (row 27) |
| 18 | Hardening | HTTPS redirection + HSTS, security headers, CORS from config, request size limits, ProblemDetails (RFC 7807) everywhere, FluentValidation |
| 19 | Observability | Serilog JSON logs, correlation id, OpenTelemetry traces + metrics (OTLP optional), `/health/live` and `/health/ready` |
| 20 | Audit log | Security events (login ok/failed, lockout, password/MFA changes, token reuse, session revoked, admin actions) in **MongoDB** (indexes + TTL retention), saved in the SQL transaction through the outbox and copied to MongoDB by the worker (idempotent, retried while MongoDB is down); admin query API reads them back. Falls back to a SQL table when MongoDB is not configured |
| 21 | Database | EF Core 10 on **SQL Server** (migrations applied on start when a flag is set, database created if missing); SQLite in-memory for the fast tests; admin seeded from config |
| 22 | API docs | OpenAPI document + Scalar UI with the Bearer scheme configured |
| 23 | Configuration | Options pattern with validation **on startup** (bad config = app refuses to start) |
| 24 | Sessions (devices) API | `GET /api/v1/users/me/sessions` lists each signed-in device (start, last activity, expiry, IP, user agent, `current`); `DELETE .../sessions/{id}` signs one out (refresh tokens revoked, its access tokens denylisted by `sid`); another user's id gives 404 |
| 25 | Transactional outbox | Emails and MongoDB audit events are saved in the same EF Core transaction as the change; a hosted `BackgroundService` delivers them with leases (safe on several instances), Polly retries + timeout, exponential backoff and a dead-letter state; email payloads encrypted at rest |
| 26 | Measured performance | BenchmarkDotNet suite over the real HTTP pipeline (`benchmarks/`); revocation lookups pipelined, validation parameters and JWKS cached per key set, EF Core compiled queries on the hot lookups; **k6 load tests** (`loadtests/`) against the running service (numbers in section 12) |
| 27 | Distributed rate limiting | `RateLimiting:Store=Redis`: one atomic Lua `INCR` + `PEXPIRE` per fixed window (Redis Cluster safe), the windows counted concurrently, `Retry-After` from the key's TTL; if Redis fails or is slow (250 ms) the same limits apply in memory and Redis is retried after 15 s; metric `auth.ratelimit.redis_fallbacks` |
| 28 | Real-infrastructure tests in CI | Testcontainers starts SQL Server 2025, MongoDB 8 and Redis 7 in GitHub Actions; locally the tests use the servers already running (fast path) or skip themselves |
| 29 | Kubernetes | Helm chart (`deploy/helm/authservice`): HPA on CPU, PodDisruptionBudget, startup/liveness/readiness probes, non-root read-only pod, secrets from an existing Secret |

Also included: token revocation endpoint (RFC 7009, `/oauth/revoke`), Dockerfile (multi-stage, chiseled, non-root),
docker-compose (API + SQL Server + MongoDB + Redis + MailHog), `run-local.sh` (start/stop/status/logs), nginx/systemd/deploy script for an Ubuntu VM, Helm chart, k6 load tests, GitHub Actions CI.

---

## 2. Architecture

Clean Architecture: dependencies point inwards. The domain knows nothing about EF Core or ASP.NET.

```mermaid
flowchart LR
    subgraph Clients
        SPA[Web / mobile app]
        SVC[Other microservices]
    end

    subgraph AuthService
        API["AuthService.Api<br/>Minimal APIs, middleware,<br/>JwtBearer, RateLimiter, OpenAPI"]
        APP["AuthService.Application<br/>Use-case services, DTOs,<br/>validators, interfaces"]
        DOM["AuthService.Domain<br/>Entities + rules<br/>(User, RefreshToken, ...)"]
        INF["AuthService.Infrastructure<br/>EF Core, repositories, JWT/keys,<br/>TOTP, hashing, email, cache"]
        WRK["OutboxWorker<br/>(BackgroundService)"]
    end

    PG[(SQL Server<br/>users, roles, tokens, keys,<br/>DataProtection keys)]
    MG[(MongoDB<br/>audit / security events<br/>TTL retention)]
    RD[(Redis<br/>jti / sid denylist, security stamps,<br/>shared rate-limit counters)]
    SMTP[SMTP server]
    IDP[Google / GitHub]
    OTEL[OTLP collector]

    SPA -->|HTTPS JSON| API
    SVC -->|/oauth/token, /oauth/introspect, JWKS| API
    API --> APP --> DOM
    INF --> APP
    API --> INF
    INF --> PG
    INF --> MG
    INF --> RD
    API -->|rate-limit counters| RD
    INF -->|outbox rows in the same transaction| PG
    WRK -->|claim due rows| PG
    WRK -->|emails| SMTP
    WRK -->|audit events, idempotent| MG
    API -->|OAuth code + PKCE| IDP
    API -.->|traces, metrics| OTEL
```

Request pipeline (order matters):

`ForwardedHeaders -> CorrelationId -> Serilog request log -> ExceptionHandler/ProblemDetails -> SecurityHeaders -> HSTS -> HttpsRedirection -> Routing -> CORS -> (email peek for rate limit) -> RateLimiter -> Authentication -> Authorization -> Endpoint (+ FluentValidation filter)`

**Background work:** `OutboxWorker` (a hosted `BackgroundService` in the same process) delivers queued emails and
MongoDB audit events from the `outbox_messages` table. Every instance may run it; leases stop two instances from
delivering the same message at the same time.

**Stateless API:** no session state in memory. Everything that must be shared lives in SQL Server (users, refresh
tokens, signing keys, Data Protection key ring), MongoDB (audit events) or Redis (revocation lists, rate-limit
counters). Any instance can serve any request.

**Token lifecycle at a glance** (sections 8.1 and 8.2 show each step in detail):

```mermaid
sequenceDiagram
    autonumber
    participant C as Client app
    participant A as AuthService
    participant R as Redis
    participant DB as SQL Server
    participant O as Orders API (downstream)
    C->>A: POST /api/v1/auth/login {email, password}
    A->>R: rate-limit counters (global IP, login IP, login email), one pipelined batch
    A->>DB: user by email, PBKDF2 verify, new refresh-token family, outbox row (audit)
    A-->>C: access token (RS256 JWT, 15 min) + refresh token (opaque, 7 days)
    O->>A: GET /.well-known/jwks.json (cached, ETag / 304)
    C->>O: GET /orders, Authorization: Bearer <JWT>
    O->>O: verify signature, iss, aud, exp with the public key (no call to AuthService)
    O-->>C: 200
    Note over C,A: 15 minutes later the access token expires
    C->>A: POST /api/v1/auth/refresh {refreshToken}
    A->>DB: consume the old token, issue the next one in the same family (rotation)
    A-->>C: new access token + new refresh token
    C->>A: GET /api/v1/users/me (Bearer)
    A->>R: jti, sid and security stamp lookups, pipelined (revocation)
    A->>DB: read the profile (no tracking)
    A-->>C: 200 profile
```

---

## 3. Tech stack

| Area | Choice | Version |
|------|--------|---------|
| Runtime / SDK | .NET 10 (`net10.0`), C# 14 | SDK pinned in `global.json` to 10.0.404 with `rollForward: latestFeature`; built and tested with SDK **10.0.405** / runtime **10.0.16** |
| Web | ASP.NET Core Minimal APIs | 10.0 |
| ORM | EF Core | 10.0.16 |
| Relational DB | SQL Server 2025 via `Microsoft.EntityFrameworkCore.SqlServer`; SQLite in-memory for fast tests | 10.0.16 |
| Document DB | MongoDB via the official `MongoDB.Driver` (audit events) | 3.14.1, MongoDB 8 |
| Cache | Redis via `Microsoft.Extensions.Caching.StackExchangeRedis` | 10.0.16, Redis 7 |
| Tokens | `Microsoft.IdentityModel.JsonWebTokens` (RS256) | 8.25.0 |
| Password hashing | ASP.NET Core Identity `PasswordHasher` (PBKDF2) | 10.0 |
| MFA | Otp.NET | 1.4.1 |
| Validation | FluentValidation | 12.2.0 |
| External login | `Microsoft.AspNetCore.Authentication.Google`, `AspNet.Security.OAuth.GitHub` | 10.0.16, 10.1.0 |
| Email | MailKit | 5.0.0 |
| Resilience | Polly.Core (retry with jitter + timeout for outbox deliveries) | 8.6.5 |
| Benchmarks | BenchmarkDotNet (in-process toolchain) | 0.15.8 |
| Load tests | k6 (JavaScript scenarios: ramping VUs, constant arrival rate, thresholds) | 2.4.0 |
| Real-infra tests in CI | Testcontainers for .NET (SQL Server, MongoDB, Redis modules) | 4.17.0 |
| Kubernetes | Helm chart (apiVersion v2), linted with Helm | 4.3.3 |
| Logging | Serilog.AspNetCore (compact JSON) | 10.0.0 |
| Telemetry | OpenTelemetry (.NET) + OTLP exporter | 1.21.0 |
| API docs | Microsoft.AspNetCore.OpenApi + Scalar | 10.0.16, 3.4.3 |
| Tests | xUnit 2.9.3, Shouldly 4.3.0, NSubstitute 6.2.0, WebApplicationFactory, FakeTimeProvider, coverlet 10.1.1, ReportGenerator 5.6.3 | |
| Build | Central Package Management, nullable on, warnings as errors, `latest-recommended` analyzers | |

`Microsoft.Bcl.Cryptography` is pinned to 10.0.16 because IdentityModel pulls in 10.0.2, which is affected by
advisory GHSA-jhxf-6qff-p2jg (fixed in 10.0.16). Use runtime 10.0.16 or newer for the same reason.

---

## 4. Folder structure

```
AuthService/
├── AuthService.sln
├── global.json                 # .NET SDK 10.0.404, rollForward latestFeature
├── Directory.Build.props       # net10.0, nullable, warnings as errors, analyzers
├── Directory.Packages.props    # central package versions
├── dotnet-tools.json           # dotnet-ef, reportgenerator (local tools)
├── coverlet.runsettings        # coverage settings (excludes generated migrations)
├── run-local.sh                # start / stop / status / logs for local runs (SQL Server + MongoDB)
├── Dockerfile, .dockerignore, docker-compose.yml, .env.example
├── .github/workflows/ci.yml    # restore, build, test + coverage (Testcontainers), helm lint, docker build
├── deploy/                     # nginx site, systemd unit, deploy.sh, env example, VM guide
│   └── helm/authservice/       # Helm chart: Deployment, Service, ConfigMap, HPA, PDB, Ingress
├── loadtests/                  # k6 scripts (smoke, read-heavy, login-refresh, rate-limit) + run-local.sh
├── docs/                       # CHANGE_HISTORY.md (index of every pass), IMPROVEMENTS_<date>.md, RESUME_SNIPPET.md
├── benchmarks/AuthService.Benchmarks/  # BenchmarkDotNet: hot paths over the real HTTP pipeline
├── src/
│   ├── AuthService.Domain/          # User, Role, RefreshToken, OneTimeToken, RecoveryCode,
│   │                                # ExternalLogin, ServiceClient, AuditLog, SigningKey, LockoutPolicy, OutboxMessage
│   ├── AuthService.Application/     # services (Authentication, Account, Mfa, ExternalLogin,
│   │   │                            # ClientCredentials, Introspection, Admin, UserProfile),
│   │   ├── Abstractions/            # repository + security interfaces
│   │   ├── Security/                # PasswordPolicy (+ common-passwords.txt), SecureToken, RecoveryCodes
│   │   ├── Validation/              # FluentValidation validators
│   │   └── Dtos/, Options/, Common/ # requests/responses, options, Result/Error, telemetry
│   ├── AuthService.Infrastructure/
│   │   ├── Persistence/             # AuthDbContext, entity configs, repositories, UnitOfWork,
│   │   │                            # CompiledQuery, DatabaseInitializer (migrate + seed + Mongo indexes), Migrations/ (SQL Server)
│   │   ├── Auditing/                # MongoAuditLogRepository, AuditEventDocument, indexes, MongoOptions
│   │   ├── Outbox/                  # OutboxWriter, OutboxProcessor + OutboxWorker (BackgroundService), handlers
│   │   ├── Tokens/                  # SigningKeyStore (rotation), JwtTokenService, revocation store
│   │   ├── Security/                # IdentityPasswordHasher, TotpService, DataProtection protector
│   │   └── Email/                   # Console + SMTP senders
│   └── AuthService.Api/
│       ├── Program.cs               # pipeline
│       ├── Endpoints/               # Auth, Mfa, Users, Admin, OAuth, WellKnown, ExternalAuth
│       ├── Security/                # JwtBearer setup, rate limiting (memory or Redis), security headers, policies
│       ├── Observability/           # correlation id, health writer, Redis + MongoDB health checks
│       └── Configuration/, Http/    # options, DI wiring, OpenAPI, ProblemDetails mapping, validation filter
└── tests/
    ├── AuthService.UnitTests/        # 179 tests
    └── AuthService.IntegrationTests/ # 111 tests: 100 on SQLite in-memory + 11 on real SQL Server/MongoDB/Redis
        └── RealInfrastructure/      # Category=RealInfrastructure: local servers, or Testcontainers when
                                     # AUTHSERVICE_IT_CONTAINERS=true (CI); skipped when neither is available
```

---

## 5. Run it locally

### Prerequisites

.NET 10 SDK. If it is not installed system-wide:

```bash
curl -sSL https://dot.net/v1/dotnet-install.sh -o dotnet-install.sh
bash dotnet-install.sh --channel 10.0 --install-dir ~/.dotnet
export DOTNET_ROOT=~/.dotnet PATH=~/.dotnet:$PATH
dotnet --version   # 10.0.4xx
```

### Option A: local SQL Server + MongoDB (`./run-local.sh`, recommended)

Expected local servers (both in Docker):

| Store | Address | Notes |
|---|---|---|
| SQL Server 2025 Developer | `localhost,1433`, user `sa` | database `AuthService` is created by the migrations on first start |
| MongoDB | `mongodb://localhost:27017` (no auth) | database `authservice`, collection `audit_events` |

`appsettings.Development.json` points at both (no password in it). **The SQL password is never committed.** Give it
to the app once, in one of these ways (highest priority last):

```bash
# 1. user-secrets (recommended; stored in ~/.microsoft/usersecrets/auth-service-shubham/secrets.json, outside the repo)
dotnet user-secrets set "Database:Password" "<sa password>" --project src/AuthService.Api
# 2. or a git-ignored file: src/AuthService.Api/appsettings.Local.json  ->  { "Database": { "Password": "<sa password>" } }
# 3. or an environment variable
export Database__Password='<sa password>'
```

The connection string and the password are combined at startup (`SqlConnectionStringBuilder`), so the connection
string itself never contains a secret. Then:

```bash
./run-local.sh            # build, start in the background on http://localhost:5080, wait until healthy
./run-local.sh status     # pid + /health/ready
./run-local.sh logs       # follow logs/authservice.log
./run-local.sh stop       # stop it
./run-local.sh restart
./run-local.sh fg         # run in the foreground instead (Ctrl+C to stop)
```

| URL | What |
|---|---|
| http://localhost:5080/ | landing JSON with links |
| http://localhost:5080/scalar/ | interactive API reference (OpenAPI JSON at `/openapi/v1.json`) |
| http://localhost:5080/health | all checks (SQL Server, MongoDB, Redis if configured) |
| http://localhost:5080/health/live, `/health/ready` | liveness / readiness |
| http://localhost:5080/.well-known/openid-configuration | discovery (and `/.well-known/jwks.json`) |

On startup the API applies EF Core migrations (creates the `AuthService` database if needed), seeds roles and the
dev admin, and creates the MongoDB indexes. Emails (verification/reset links) are printed to the log in
Development. Dev admin: `admin@example.com` / `CHANGE-ME-Placeholder-1!` (placeholder, dev only).

*Why nothing listened on 5080 before:* the API only runs while a `dotnet run` process is alive; earlier it was only
started for short smoke tests. `run-local.sh` keeps it running in the background (pid in `.run/`, log in `logs/`,
both git-ignored).

### Option B: full stack in Docker (SQL Server + MongoDB + Redis + MailHog)

```bash
cp .env.example .env        # set MSSQL_SA_PASSWORD and SEED_ADMIN_PASSWORD at least
docker compose up --build
# API:     http://localhost:8080   (Scalar at /scalar)
# MailHog: http://localhost:8025   (see the verification emails)
```

Migrations are applied on start (`Database__MigrateOnStartup=true` in compose). The compose stack does not publish
1433/27017, so it does not clash with SQL Server / MongoDB containers you already run.

> The compose stack has not been run end to end yet; the image uses the `noble-chiseled-extra` variant because
> `Microsoft.Data.SqlClient` needs ICU (it refuses globalization-invariant mode). CI builds the image on every push.

### Useful commands

```bash
dotnet build                                   # 0 warnings expected (warnings are errors)
dotnet test                                    # all tests (real-infrastructure ones skip themselves if the servers are down)
dotnet test --filter Category!=RealInfrastructure   # only the fast, self-contained tests
dotnet test --filter Category=RealInfrastructure    # only the SQL Server + MongoDB + Redis tests
AUTHSERVICE_IT_CONTAINERS=true dotnet test          # same, on throw-away Testcontainers (needs only Docker; what CI does)
loadtests/run-local.sh                              # k6 load tests against a local Release build (section 12)
# New migration (design-time factory targets SQL Server; override with AUTHSERVICE_DESIGN_CONNECTION):
dotnet ef migrations add <Name> -p src/AuthService.Infrastructure -s src/AuthService.Infrastructure -o Persistence/Migrations
```

---

## 6. Configuration

All settings use the options pattern and are **validated at startup** (`ValidateDataAnnotations` + `ValidateOnStart`).
In environment variables use `__` for nesting, e.g. `Jwt__Issuer`. Secrets go in environment variables or
`dotnet user-secrets` (Development), or the git-ignored `appsettings.Local.json`, never in git.
`appsettings.Development.json` contains placeholders only.

| Key (env var form) | Default | Meaning |
|---|---|---|
| `ConnectionStrings__Database` | (empty) | SQL Server (or SQLite) connection string, without the password |
| `Database__Password` | (empty) | SQL Server password, merged into the connection string at startup (keep it in user-secrets / env) |
| `ConnectionStrings__Redis` | (empty) | Redis connection; empty = in-memory cache (single instance only) |
| `Database__Provider` | `SqlServer` | `SqlServer` or `Sqlite` (SQLite is for tests) |
| `Database__MigrateOnStartup` | `false` (`true` in Development) | Apply migrations, creating the database if needed (SQL Server) / create schema (SQLite) on start |
| `Mongo__ConnectionString` | (empty; `mongodb://localhost:27017` in Development) | MongoDB for audit events; empty = audit events go to the SQL `audit_logs` table |
| `Mongo__Database` / `Mongo__AuditCollection` | `authservice` / `audit_events` | |
| `Mongo__AuditRetentionDays` | `365` | TTL index: MongoDB deletes older audit events automatically |
| `Jwt__Issuer` | `https://auth.shubhamserver.in` | `iss` claim and base URL in discovery |
| `Jwt__Audience` | `shubhamserver-api` | `aud` claim |
| `Jwt__AccessTokenLifetimeMinutes` | `15` | Access token lifetime |
| `Jwt__RefreshTokenLifetimeDays` | `7` | Refresh token lifetime (sliding: each refresh issues a new 7-day token) |
| `Jwt__SessionAbsoluteLifetimeDays` | `30` | Absolute session lifetime: after this the user must sign in again, however often the session was refreshed |
| `Jwt__KeyRotationDays` | `90` | Auto-rotate signing key after N days (0 = off) |
| `Jwt__RetiredKeyPublishHours` | `24` | How long a retired key stays in JWKS (must be > access token lifetime) |
| `Jwt__KeyCacheSeconds` | `60` | Per-instance in-memory key cache |
| `Jwt__ClockSkewSeconds` | `30` | Allowed clock difference |
| `PasswordPolicy__MinLength` / `MaxLength` | `10` / `128` | Length rules |
| `PasswordPolicy__Require{Uppercase,Lowercase,Digit,NonAlphanumeric}` | `true` | Character classes |
| `PasswordPolicy__BlockCommonPasswords` | `true` | Built-in common/breached list |
| `PasswordHashing__IterationCount` | `210000` | PBKDF2 iterations |
| `Lockout__MaxFailedAttempts` | `5` | Failures before lockout |
| `Lockout__BaseLockoutSeconds` / `MaxLockoutMinutes` | `60` / `60` | Exponential cooldown start and cap |
| `Account__RequireConfirmedEmail` | `true` | Block login until email is verified |
| `Account__FrontendBaseUrl` | `https://auth.shubhamserver.in` | Base for links in emails |
| `Account__EmailVerificationTokenLifetimeHours` | `24` | |
| `Account__PasswordResetTokenLifetimeMinutes` | `30` | |
| `Account__MfaChallengeLifetimeMinutes` | `5` | Time to type the TOTP code after the password |
| `Account__MfaIssuer` | `AuthService` | Name shown in authenticator apps |
| `Email__Provider` | `Console` | `Console` or `Smtp` |
| `Email__FromAddress`, `Email__Smtp__Host/Port/Security/Username/Password` | | SMTP settings (`Security`: `StartTls`, `SslOnConnect`, `None`) |
| `Seed__AdminEmail`, `Seed__AdminPassword` | (empty) | First admin, created once if both are set and the password passes the policy |
| `Cors__AllowedOrigins__0..n` | none | Browser origins allowed |
| `Security__UseHttpsRedirection` | `true` | Redirect HTTP to HTTPS (health endpoints excluded) |
| `Security__MaxRequestBodyBytes` | `65536` | Kestrel request body limit |
| `Security__EnableApiDocs` | `false` | Expose OpenAPI + Scalar outside Development |
| `Security__KnownProxies__0..n` | none | Proxy IPs/CIDRs whose `X-Forwarded-*` headers are trusted |
| `RateLimiting__Enabled` | `true` | |
| `RateLimiting__Store` | `Memory` | `Memory` = per instance; `Redis` = counters shared by every instance (needs `ConnectionStrings__Redis`, else the app refuses to start) |
| `RateLimiting__RedisKeyPrefix` | `authservice:rl:` | Prefix of the counter keys |
| `RateLimiting__RedisTimeoutMilliseconds` | `250` | A slower Redis answer counts as a failure: the request uses the in-memory limits |
| `RateLimiting__RedisRetryAfterFailureSeconds` | `15` | After a failure, in-memory limits for this long before Redis is tried again |
| `RateLimiting__GlobalPerIpPerMinute` | `600` | Whole API, per IP |
| `RateLimiting__{Login,Register,ForgotPassword,Token}__{PerIpPermitLimit,PerEmailPermitLimit,WindowSeconds}` | see appsettings | Per-endpoint limits |
| `ExternalAuth__Google__ClientId/ClientSecret` | (empty) | Google is enabled only when both are set |
| `ExternalAuth__GitHub__ClientId/ClientSecret` | (empty) | GitHub is enabled only when both are set |
| `ExternalAuth__AllowedReturnUrls__0..n` | none | Front-end URLs allowed after external login |
| `OpenTelemetry__ServiceName` / `OtlpEndpoint` | `auth-service` / empty | OTLP exporter (gRPC) when set |
| `Outbox__EnableWorker` | `true` | Run the outbox worker in this instance (safe on every instance) |
| `Outbox__BatchSize` / `PollIntervalSeconds` / `LeaseSeconds` | `50` / `5` / `60` | Messages per batch; poll when not woken by a commit; how long a claim lasts |
| `Outbox__MaxAttempts` / `BaseRetryDelaySeconds` / `MaxRetryDelayMinutes` | `8` / `30` / `60` | Backoff 30 s, 1 min, 2 min ... capped at 60 min; parked as `Failed` after 8 attempts |
| `Outbox__InProcessRetries` / `InProcessRetryDelayMilliseconds` / `DeliveryTimeoutSeconds` | `2` / `200` / `30` | Polly: quick retries with jitter inside one attempt, timeout per try |
| `Outbox__RetentionHours` | `168` | Delivered messages are deleted after 7 days (failed ones are kept) |

---

## 7. API reference with curl

Base URL below: `B=http://localhost:5080`. Errors are `application/problem+json` (RFC 7807) with `code`,
`traceId` and `correlationId`; OAuth endpoints return `{"error","error_description"}` as RFC 6749 requires.

### Account and session

```bash
# Register (always 202, even if the email exists)
curl -X POST $B/api/v1/auth/register -H 'Content-Type: application/json' \
  -d '{"email":"jane@example.com","password":"Correct-Horse-42-Battery"}'

# Verify email (token from the email link)
curl -X POST $B/api/v1/auth/verify-email -H 'Content-Type: application/json' -d '{"token":"<token>"}'

# Resend verification (always 202)
curl -X POST $B/api/v1/auth/resend-verification -H 'Content-Type: application/json' -d '{"email":"jane@example.com"}'

# Login -> {access_token, token_type, expires_in, refresh_token}
#       or {mfa_required: true, mfa_token, expires_in} when MFA is on
curl -X POST $B/api/v1/auth/login -H 'Content-Type: application/json' \
  -d '{"email":"jane@example.com","password":"Correct-Horse-42-Battery"}'

# Second step of an MFA login (TOTP code OR recovery code)
curl -X POST $B/api/v1/auth/login/mfa -H 'Content-Type: application/json' -d '{"mfaToken":"<mfa_token>","code":"123456"}'
curl -X POST $B/api/v1/auth/login/mfa -H 'Content-Type: application/json' -d '{"mfaToken":"<mfa_token>","recoveryCode":"k7m2p-x9q4r"}'

# Refresh (rotation: the old refresh token stops working)
curl -X POST $B/api/v1/auth/refresh -H 'Content-Type: application/json' -d '{"refreshToken":"<refresh_token>"}'

# Logout this session / all sessions
curl -X POST $B/api/v1/auth/logout -H "Authorization: Bearer $AT" -H 'Content-Type: application/json' -d '{"refreshToken":"<optional>"}'
curl -X POST $B/api/v1/auth/logout-all -H "Authorization: Bearer $AT"

# Forgot / reset / change password
curl -X POST $B/api/v1/auth/forgot-password -H 'Content-Type: application/json' -d '{"email":"jane@example.com"}'
curl -X POST $B/api/v1/auth/reset-password -H 'Content-Type: application/json' -d '{"token":"<token>","newPassword":"Another-Strong-Pass-77"}'
curl -X POST $B/api/v1/auth/change-password -H "Authorization: Bearer $AT" -H 'Content-Type: application/json' \
  -d '{"currentPassword":"Correct-Horse-42-Battery","newPassword":"Another-Strong-Pass-77"}'

# Current user (also the OIDC userinfo endpoint)
curl $B/api/v1/users/me -H "Authorization: Bearer $AT"

# My sessions (devices): id, authMethod, startedAtUtc, lastActiveAtUtc, expiresAtUtc, ipAddress, userAgent, current
curl $B/api/v1/users/me/sessions -H "Authorization: Bearer $AT"

# Sign out one device (204; 404 if it is not one of mine)
curl -X DELETE $B/api/v1/users/me/sessions/<sessionId> -H "Authorization: Bearer $AT"
```

### MFA

```bash
curl -X POST $B/api/v1/mfa/enroll -H "Authorization: Bearer $AT"                       # {secret, otpAuthUri}
curl -X POST $B/api/v1/mfa/enroll/verify -H "Authorization: Bearer $AT" -H 'Content-Type: application/json' -d '{"code":"123456"}'  # {recoveryCodes:[...]}
curl -X POST $B/api/v1/mfa/recovery-codes -H "Authorization: Bearer $AT" -H 'Content-Type: application/json' -d '{"code":"123456"}'
curl -X POST $B/api/v1/mfa/disable -H "Authorization: Bearer $AT" -H 'Content-Type: application/json' -d '{"code":"123456"}'
```

### External login (Google / GitHub)

```bash
curl $B/api/v1/auth/external/providers                     # ["google","github"] (only configured ones)
# In a browser:
#   $B/api/v1/auth/external/google?returnUrl=https://app.example.com/auth/callback
# -> Google -> back to the app with ?code=<one-time code>, then:
curl -X POST $B/api/v1/auth/external/exchange -H 'Content-Type: application/json' -d '{"code":"<code>"}'
```

### Admin (permission-protected)

```bash
curl "$B/api/v1/admin/users?page=1&pageSize=20&search=jane" -H "Authorization: Bearer $ADMIN"      # users:read
curl -X POST $B/api/v1/admin/users/<id>/roles -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' -d '{"role":"Admin"}'  # roles:assign
curl -X DELETE $B/api/v1/admin/users/<id>/roles/Admin -H "Authorization: Bearer $ADMIN"            # roles:assign
curl -X POST $B/api/v1/admin/users/<id>/lock   -H "Authorization: Bearer $ADMIN"                   # users:manage
curl -X POST $B/api/v1/admin/users/<id>/unlock -H "Authorization: Bearer $ADMIN"                   # users:manage
curl "$B/api/v1/admin/audit-logs?eventType=account.locked" -H "Authorization: Bearer $ADMIN"       # audit:read
curl -X POST $B/api/v1/admin/clients -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d '{"name":"orders-service","scopes":["orders:read","orders:write"]}'                           # clients:manage -> secret shown once
curl -X POST $B/api/v1/admin/keys/rotate -H "Authorization: Bearer $ADMIN"                         # keys:manage
```

### OAuth 2.0 endpoints (form-encoded)

```bash
# Client credentials (HTTP Basic = client_secret_basic; form fields also accepted)
curl -X POST $B/oauth/token -u "$CLIENT_ID:$CLIENT_SECRET" -d grant_type=client_credentials -d scope=orders:read

# Refresh token grant
curl -X POST $B/oauth/token -d grant_type=refresh_token -d refresh_token=<refresh_token>

# Password grant -> 400 {"error":"unsupported_grant_type"} (on purpose, see section 9)

# Introspection (RFC 7662), caller must be a registered client
curl -X POST $B/oauth/introspect -u "$CLIENT_ID:$CLIENT_SECRET" -d token=<access_or_refresh_token>

# Revocation (RFC 7009), always 200
curl -X POST $B/oauth/revoke -d token=<refresh_token>
```

### Discovery and health

```bash
curl $B/.well-known/openid-configuration
curl $B/.well-known/jwks.json
curl $B/health/live      # process is up (no dependency checks)
curl $B/health/ready     # SQL Server + MongoDB (+ Redis when configured) reachable
curl $B/health           # every check with details
curl $B/                 # landing JSON with links
```

---

## 8. How the main flows work

### 8.1 Login (with lockout and anti-enumeration)

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant A as AuthService
    participant DB as SQL Server
    C->>A: POST /api/v1/auth/login {email, password}
    A->>A: RateLimiter (global IP, login IP, login email)
    A->>DB: find user by normalized email
    alt unknown email / locked / disabled / no password
        A->>A: run a dummy PBKDF2 check (same timing)
        A->>DB: audit login.failed
        A-->>C: 401 "Invalid email or password, or the account is temporarily locked."
    else wrong password
        A->>DB: failed count +1 (lock after N, cooldown doubles each time), audit
        A-->>C: 401 same generic message
    else right password, email not verified
        A-->>C: 403 auth.email_not_verified
    else MFA enabled
        A->>DB: store hash of a 5-minute mfa_token
        A-->>C: 200 {mfa_required: true, mfa_token}
    else success
        A->>DB: reset counters, store SHA-256(refresh token) in a new family, audit login.succeeded
        A-->>C: 200 {access_token (RS256, 15 min), refresh_token (opaque, 7 days)}
    end
```

### 8.2 Refresh rotation and reuse detection

```mermaid
sequenceDiagram
    autonumber
    participant U as Legit client
    participant X as Attacker (stole RT1)
    participant A as AuthService
    participant DB as SQL Server
    participant R as Redis
    U->>A: refresh RT1
    A->>DB: RT1 active? yes -> mark consumed, create RT2 (same family)
    A-->>U: AT2 + RT2
    X->>A: refresh RT1 (already consumed!)
    A->>DB: revoke every active token in the family (RT2 too)
    A->>R: denylist sid = family id (kills AT2 and other access tokens of this session)
    A->>DB: audit token.refresh_reuse_detected
    A-->>X: 401 invalid_grant
    U->>A: refresh RT2
    A-->>U: 401 invalid_grant -> user signs in again
```

Two parallel refreshes of the same token (e.g. two browser tabs) are handled by an optimistic concurrency stamp on
the refresh-token row: one wins, the other gets `invalid_grant`, and the family is **not** revoked because that is
not theft.

**Absolute session lifetime.** Every refresh token stores `SessionStartedAtUtc` (the original sign-in), copied to
each rotated token. A new token expires at `min(now + 7 days, sessionStart + 30 days)`, so a session that is refreshed
every day still ends 30 days after the sign-in. Without this cap, anyone holding a valid refresh token (including
an attacker who stole one and keeps rotating it before the user does) could keep the session alive forever.

### 8.3 External login (Google / GitHub) with PKCE and state

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser / SPA
    participant A as AuthService
    participant G as Google or GitHub
    B->>A: GET /api/v1/auth/external/google?returnUrl=https://app/cb
    A->>A: check returnUrl against allow-list (no open redirect)
    A->>A: create code_verifier + state, keep them in an encrypted correlation cookie
    A-->>B: 302 to Google (client_id, redirect_uri, state, code_challenge=S256(verifier))
    B->>G: user signs in and consents
    G-->>B: 302 /signin-google?code=...&state=...
    B->>A: GET /signin-google?code&state
    A->>A: validate state against the cookie (CSRF protection)
    A->>G: POST token endpoint: code + code_verifier + client_secret
    G-->>A: provider tokens -> read profile (sub, email, email_verified)
    A->>A: store profile in a 5-minute "External" cookie, redirect to our callback
    B->>A: GET /api/v1/auth/external/callback
    A->>A: find by (provider, sub) or link by VERIFIED email or create user
    A-->>B: 302 https://app/cb?code=<one-time code, 60 s>
    B->>A: POST /api/v1/auth/external/exchange {code}
    A-->>B: our own access + refresh tokens
```

The service never forwards Google/GitHub tokens to clients; downstream services only ever see our JWTs.
If a local account with the same email exists but was never verified, its password is removed on linking, which
blocks "pre-account takeover" (an attacker registering the victim's email first).

### 8.4 MFA enrollment and login

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant A as AuthService
    participant App as Authenticator app
    C->>A: POST /api/v1/mfa/enroll (Bearer)
    A->>A: 160-bit secret, encrypted with Data Protection, stored as "pending"
    A-->>C: {secret, otpauth://totp/...}
    C->>App: scan QR code
    C->>A: POST /api/v1/mfa/enroll/verify {code}
    A->>A: verify TOTP (30 s step, +/-1 step drift)
    A-->>C: MFA on + 10 recovery codes (only hashes stored, shown once)
    Note over C,A: next login
    C->>A: POST /api/v1/auth/login
    A-->>C: {mfa_required, mfa_token}
    C->>A: POST /api/v1/auth/login/mfa {mfa_token, code}
    A->>A: code valid AND time step newer than the last one used (no replay)
    A-->>C: tokens (amr = "mfa")
```

Wrong MFA codes count towards the same lockout as wrong passwords.

### 8.5 Password reset

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant A as AuthService
    participant W as Outbox worker
    participant M as Email
    participant R as Redis
    C->>A: POST /forgot-password {email}
    A->>A: invalidate older reset tokens, store SHA-256 of a new one (30 min)
    A->>A: same transaction: outbox row with the encrypted email (link .../reset-password?token=...)
    A-->>C: 202 (same answer whether or not the email exists)
    W->>M: deliver the email (retries with backoff if SMTP fails)
    C->>A: POST /reset-password {token, newPassword}
    A->>A: token usable? password passes policy (incl. not containing the email)?
    A->>A: new PBKDF2 hash, new security stamp, clear lockout, mark email verified, consume token
    A->>A: revoke every refresh token of the user
    A->>R: publish new security stamp -> every old access token is rejected now
    A->>A: same transaction: outbox row "your password was changed"
    A-->>C: 200
    W->>M: deliver it
```

### 8.6 Transactional outbox (emails and MongoDB audit events)

```mermaid
sequenceDiagram
    autonumber
    participant A as Request (e.g. register)
    participant DB as SQL Server
    participant S as OutboxSignal
    participant W as OutboxWorker (each instance)
    participant H as Handler (SMTP / MongoDB)
    A->>DB: one SaveChanges: the user row + outbox_messages rows (email encrypted, audit event)
    A->>S: after the commit: wake the worker
    A-->>A: 202 to the client (nothing sent inline)
    W->>DB: SELECT due Pending rows (index on Status, NextAttemptAtUtc)
    W->>DB: UPDATE ... SET LockedUntilUtc, LockId WHERE still free (atomic claim, a lease)
    W->>DB: read back the rows with my LockId
    loop each claimed message
        W->>H: deliver (Polly: 2 quick retries + timeout)
        alt delivered
            W->>DB: Processed, payload cleared
        else failed
            W->>DB: Attempts+1, error, NextAttemptAtUtc = now + 30 s x 2^n (max 1 h)
        end
    end
```

```mermaid
stateDiagram-v2
    [*] --> Pending: saved with the business change
    Pending --> Leased: claimed by a worker (LockedUntilUtc)
    Leased --> Processed: delivered
    Leased --> Pending: failed, retry later (backoff)
    Leased --> Pending: worker died, lease ran out
    Leased --> Failed: 8th failed attempt (dead letter, kept)
    Processed --> [*]: purged after 7 days
```

### 8.7 Rate limiting with Redis and the in-memory fallback

```mermaid
flowchart TD
    REQ[Request] --> PEEK[Email peek middleware<br/>login / register / forgot-password / token]
    PEEK --> STORE{RateLimiting:Store}
    STORE -->|Memory| MEM[In-memory fixed windows<br/>per instance]
    STORE -->|Redis| COOL{Redis failed in the<br/>last 15 s?}
    COOL -->|yes| MEM
    COOL -->|no| LUA["Per window, concurrently:<br/>Lua INCR + PEXPIRE on first hit,<br/>returns count + PTTL"]
    LUA -->|answer within 250 ms| CMP{any count over<br/>its limit?}
    LUA -->|error or timeout| MARK[remember the failure,<br/>log + metric] --> MEM
    MEM --> CMP2{allowed?}
    CMP -->|no| R429[429 + Retry-After<br/>= longest TTL left]
    CMP -->|yes| NEXT[Authentication -> endpoint]
    CMP2 -->|no| R429
    CMP2 -->|yes| NEXT
```

---

## 9. Design decisions and trade-offs

**RS256 instead of HS256.** HS256 uses one shared secret for signing and verifying, so every service that verifies
tokens could also mint them. RS256 signs with a private key that never leaves this service; other services verify
with the public key from JWKS. Key rotation is also simpler: publish the new public key, keep the old one for a while.

**Opaque refresh tokens, JWT access tokens.** Access tokens are checked on every request by many services, so they
are self-contained JWTs (no DB call). Refresh tokens are only ever read by this service, need to be revocable, and
live long, so they are random strings looked up in the database. Nothing inside them can leak or be tampered with.

**Hash every token at rest.** Refresh tokens, reset/verification tokens, MFA challenges, client secrets and recovery
codes are stored as SHA-256 hashes. A database leak then gives an attacker nothing usable. A fast hash is fine here
because these values are 256-bit random (recovery codes: 50-bit, and they also sit behind the password and lockout);
slow hashes (PBKDF2/Argon2) exist to protect *low-entropy human passwords*, which is why passwords use PBKDF2.

**PBKDF2 (Identity PasswordHasher) instead of BCrypt/Argon2.** It is built into ASP.NET Core, FIPS-friendly, well
reviewed, and its hash format stores the algorithm and iteration count, so we can raise the cost later and upgrade
hashes transparently on the next login (this is implemented and tested). Argon2id is stronger against GPU attacks;
switching is a contained change behind `IPasswordHasher`.

**Rotation + reuse detection.** A stolen refresh token is useful for at most one refresh: whoever uses it second
triggers the revocation of the whole family. This follows the OAuth 2.0 Security BCP.

**Stateless scaling with a small, smart revocation layer.** JWTs cannot be "deleted", so three cheap checks run
after the signature check:
- `jti` denylist: kills one access token (logout); stored until that token's own expiry;
- `sid` denylist: kills every access token of one session (logout, refresh reuse);
- security stamp: kills every access token of one user (password change/reset, logout-all, admin lock, role removal).
Each Redis entry expires after at most one access-token lifetime (15 min), so the denylist stays tiny. Redis is used
because every instance must see the same list immediately; an in-memory denylist would only work on one node.

**Short access tokens (15 min).** Limits the damage of a leaked token and bounds the size of the denylist.

**Sliding + absolute session lifetime.** The 7-day refresh window is sliding (good UX: active users stay signed
in), and the 30-day absolute cap forces a fresh sign-in (password + MFA) at least once a month (OWASP ASVS V3.3).
The cap is computed when a token is created, so the refresh path needs no extra query or check: an old session
simply has an expired token. Trade-off: one extra column (`SessionStartedAtUtc`) and a migration that backfills
existing rows from `CreatedAtUtc`.

**Brute-force protection on every TOTP check, not only at login.** A 6-digit code has 1,000,000 values. The login
MFA step already counted wrong codes towards the lockout, but the step-up checks (disable MFA, regenerate recovery
codes) did not, so a stolen access token could be used to guess the code and switch MFA off. All of them now share
the same account lockout, and a locked account gets `403 mfa.locked`. Trade-off: an attacker with a stolen access
token can lock the real user out for a short, capped cooldown, which is the same trade-off as login lockout.

**PKCE + state for external login.** `state` stops CSRF on the callback (an attacker cannot make you log in as them).
PKCE (`code_challenge` = SHA-256 of a secret `code_verifier`) means an intercepted authorization code is useless
without the verifier. PKCE is recommended even for confidential clients by OAuth 2.1.

**No password grant.** The Resource Owner Password Credentials grant makes a client handle the user's password,
cannot support MFA or external providers properly, trains users to type passwords into third-party apps, and is
removed in OAuth 2.1. Users sign in through `/api/v1/auth/login`; machines use `client_credentials`.

**Lockout vs enumeration.** Lockout stops online guessing, but a "your account is locked" message would confirm the
account exists. So every failure (unknown email, wrong password, locked, disabled) returns the same 401 text, and
unknown emails still pay for a dummy password hash so timing does not leak either. Registration and forgot-password
always return 202 with the same body; the real owner gets an email instead. Registering an email that is already taken
also pays for a dummy hash (since 27 Dec), so it takes as long as a real registration. Lockout has an exponential, capped
cooldown so an attacker cannot lock someone out forever (and per-email rate limits slow down the attempt).

**Keys and secrets.** Signing keys live in the database (private key encrypted with ASP.NET Core Data Protection),
so every instance signs with the same key and rotation is one API call. The Data Protection key ring itself is stored
in the database too. In a bigger setup these would move to Azure Key Vault or an HSM.

**Result objects instead of exceptions for expected failures.** Wrong passwords are normal events, not exceptional
ones. Services return `Result<T>`; the API maps them to ProblemDetails. Exceptions are kept for real bugs and are
turned into a generic 500 by the global exception handler (no stack traces leak).

**Polyglot persistence: SQL Server for state, MongoDB for the audit trail.** Users, roles, refresh tokens and keys
need transactions, foreign keys, unique constraints (one account per email) and optimistic concurrency (refresh
rotation), which is what a relational database is for. Audit events are different: append-only, written on almost
every request, read rarely (by admins, filtered by user or event type), with free-form details and a retention
period. MongoDB fits that: cheap inserts, a TTL index deletes old events with no cleanup job, and the audit volume
never bloats or locks the transactional tables. The application layer only sees `IAuditLogRepository`, so the
store is a configuration choice (without `Mongo:ConnectionString` the SQL table is used, which keeps tests simple).

**Transactional outbox for emails and MongoDB audit events.** Two databases (or a database and an SMTP server)
cannot share a transaction. Before 27 Dec, emails were sent inline in the request (a slow or failing SMTP server
made the request slow, and a failed email was only logged), and MongoDB audit events were inserted after the SQL
commit (lost if the process died in between or MongoDB was down). Now both are rows in `outbox_messages`, added to
the same EF Core `SaveChanges` as the change itself: if the change rolls back, the message never exists; if it
commits, the message is durable. `OutboxWorker` (a hosted `BackgroundService`) is woken right after the commit and
delivers the messages:
- **Claim with a lease:** one `UPDATE ... SET LockedUntilUtc, LockId WHERE Id IN (...) AND not leased` claims a
  batch atomically, so two instances never deliver the same message at once, and a crashed worker's lease just
  runs out. No distributed lock service needed.
- **Retries at two levels:** Polly retries a delivery twice within a few hundred ms (with jitter) for blips, with a
  timeout per try; if that fails, the message is rescheduled with exponential backoff (30 s, 1 min, 2 min ... capped
  at 1 h) and parked as `Failed` after 8 attempts, kept for inspection.
- **At-least-once, so handlers are idempotent:** the MongoDB document id is the audit event id, so a repeated
  insert hits the unique `_id` and counts as done. An email can, rarely, be sent twice (the provider accepted it,
  then the process died before marking it processed); that is the accepted trade-off.
- **No secrets at rest:** email bodies contain one-time links, whose tokens the database otherwise stores only as
  hashes. The payload is encrypted with Data Protection and cleared once delivered; delivered rows are deleted
  after 7 days.
- **Trade-off:** the admin audit endpoint reads MongoDB, so a brand-new event appears there after the worker ran
  (normally milliseconds): eventual consistency. And the extra INSERT is one more row in the same transaction.

**Measure before optimizing.** I wrote a BenchmarkDotNet suite that drives the real HTTP pipeline (TestServer) on
two stacks, SQLite + in-memory cache (pure CPU) and local SQL Server + Redis + MongoDB (real round trips), and ran
it before and after each change. What paid off: running the three revocation lookups (jti, sid, security stamp)
concurrently, which pipelines them on the Redis multiplexer (one round trip instead of three); building the JwtBearer
configuration and the introspection `TokenValidationParameters` once per key snapshot instead of per request;
pre-serializing JWKS/discovery with an ETag; compiled queries and a no-tracking read for the profile. Login is
dominated by PBKDF2 (about 64 ms of CPU by design) and was left alone. Response compression was deliberately not
added: the responses are small and contain secrets, and compressing secrets next to attacker-influenced data over
TLS is the BREACH pattern.

**Compiled queries are bound to a provider.** An EF Core compiled query keeps the executor of the database
provider it first ran on. Production uses one provider, but the test suite runs SQLite and SQL Server in one
process, and a static compiled query broke registration on SQL Server (500) only when the SQLite tests ran first.
`CompiledQuery<T>` keeps one compiled query per provider name.

**Sessions API from data that already existed.** Each refresh-token family is a session and rotation keeps exactly
one active token per family, so "my devices" is a read-only query on the existing `(UserId, ExpiresAtUtc)` index;
IP and user agent were already stored on every token. Signing out a device reuses the logout path (revoke the family
+ `sid` denylist), so its access tokens stop working immediately, not after 15 minutes. Another user's session id
returns 404 (not 403), so ids cannot be probed.

**Rate limiting needs the email, but the limiter runs before model binding.** A small middleware peeks at the
JSON body of the rate-limited endpoints to find `email`, then rewinds the stream so the endpoint still reads it. It
reads at most 16 KB + 1 byte whether or not the request has a `Content-Length` (a chunked request has none), and
anything larger is refused with 413. The first version only peeked when `Content-Length` was present and small, so
a chunked or padded request silently skipped the per-email limit; the tests now reproduce both cases.

**Distributed rate limiting, but never "no limit".** In-memory limits multiply by the number of instances. With
`RateLimiting:Store=Redis` every window is a Redis counter: a Lua script does `INCR` and, on the first hit,
`PEXPIRE`, then returns the count and `PTTL`, so the check is atomic across instances and no counter can live without
an expiry. Each window is its own script call (one key per script keeps it Redis Cluster safe); the two or three
windows of a request are sent concurrently, so they are pipelined on the shared multiplexer. The limiter never
counts in the synchronous `AttemptAcquire` path (it cannot do network I/O there without blocking a thread), so the
middleware always takes the async path and a hit is counted exactly once. If Redis throws or does not answer within
250 ms, the request is checked against the same limits **in memory** (fail-safe, not fail-open), and Redis is
skipped for 15 s so an outage does not add a timeout to every request. Trade-off: a fixed window allows a burst of
up to 2x the limit across a window boundary; a sliding log would be exact but costs a sorted set per key.

**Real infrastructure in CI with Testcontainers.** The SQL Server / MongoDB / Redis tests used to skip themselves in
CI. Now `AUTHSERVICE_IT_CONTAINERS=true` starts the three containers once per test run (in parallel, on first use,
random SA password per run) and Ryuk removes them afterwards. Locally the same tests use the servers that are already
running, which is faster than starting containers. CI pre-pulls the images in the background while it restores and
builds; the test job went from 58 s to 76 s for 11 extra end-to-end tests that now really run.

**Minimal APIs + services instead of MediatR.** The use cases are straightforward; a plain service per area keeps
the code easy to read and debug. MediatR/CQRS can be introduced if cross-cutting pipelines grow.

---

## 10. Security checklist (OWASP ASVS highlights)

| ASVS area | What is in place |
|---|---|
| V2 Authentication | Min 10 chars, max 128, character classes, built-in breached/common list, no email in password; PBKDF2-SHA512 210k iterations; lockout with exponential cooldown; generic errors; dummy hash for unknown users; TOTP MFA with replay protection and hashed recovery codes; wrong TOTP codes (login and step-up) count towards the lockout; notification email on password change and on duplicate registration |
| V3 Session management | Short JWTs; rotating refresh tokens with reuse detection; absolute 30-day session lifetime; logout and logout-all revoke server-side state; users can list their sessions (devices) and sign out any one of them; all sessions end on password change/reset and admin lock |
| V4 Access control | Deny by default (default policy requires a user token); permission-based policies; admin cannot lock themselves or drop their own Admin role; machine tokens cannot call user endpoints |
| V5 Validation | FluentValidation on every body; request size limit; JSON only (OAuth endpoints form only, otherwise 415) |
| V6 Cryptography | RS256 (2048-bit RSA) with `kid`; only RS256 accepted (no `alg: none`, no HS/RS confusion); CSPRNG for every token; constant-time comparisons; secrets encrypted at rest |
| V7 Errors and logging | RFC 7807 everywhere; no stack traces to clients; structured JSON logs; audit trail (MongoDB, fed through a transactional outbox so committed events are not lost); tokens never logged (outside the Development console email sender) |
| V8 Data protection | `Cache-Control: no-store` on API responses; only hashes of tokens stored |
| V9 Communications | HTTPS redirection, HSTS (1 year), TLS at nginx (TLS 1.2/1.3) |
| V13 API | CORS allow-list, no credentials mode; rate limiting with 429 + `Retry-After` |
| V14 Configuration | No secrets in git; config validated at startup; security headers (CSP, X-Frame-Options, nosniff, Referrer-Policy, Permissions-Policy, COOP/CORP); `Server` header removed; non-root chiseled container |

CSRF: the API uses bearer tokens in the `Authorization` header (not cookies), so browsers do not attach credentials
automatically and classic CSRF does not apply. The only cookies are the short-lived external-login correlation cookies,
protected by `state`, `SameSite=Lax`, `HttpOnly` and `Secure`.

---

## 11. Scaling story

- **Horizontal scaling:** the API is stateless; run N containers behind nginx or a load balancer. No sticky sessions.
- **Key distribution:** signing keys live in SQL Server; each instance caches them for 60 s. A token with an unknown
  `kid` (rotation on another node) triggers a throttled reload (at most every 10 s, so random `kid`s cannot hammer
  the DB). Retired keys stay in JWKS for 24 h.
- **Downstream services** validate JWTs locally with JWKS (no call to us per request). They call introspection only
  when they need real-time revocation status.
- **Database:** unique indexes on `NormalizedEmail`, `TokenHash` (refresh and one-time tokens), `(Provider,
  ProviderKey)`, `ClientId`; indexes on `FamilyId`, `(UserId, ExpiresAtUtc)`, audit `OccurredAtUtc`/`EventType`.
  Every hot lookup is a single indexed equality. Optimistic concurrency avoids locks on refresh.
- **Caching:** Redis holds only small, self-expiring revocation entries. Use Redis persistence (AOF, enabled in
  compose) or a managed Redis so a restart does not forget revocations.
- **Migrations:** run as a deploy step, or enable `MigrateOnStartup` on one instance; EF Core takes a migration lock.
- **Rate limiting across instances:** with the default in-memory store the effective limit is about N times higher
  with N instances. Set `RateLimiting:Store=Redis` (the Helm chart and compose do) and the counters are shared: one
  pipelined Redis round trip per request (measured with k6 below: about +1.4 ms mean on a cached endpoint under
  load). If Redis is down the in-memory limits still apply, and the database-backed lockout remains the backstop.
- **Password hashing is CPU-bound** (by design). Scale out CPU or lower nothing: it is the main cost of `/login`.
- **Revocation checks cost one Redis round trip, not three:** the jti, sid and security-stamp lookups are started
  together and pipelined on the shared multiplexer (measured: 691 -> 201 us per token validation on local Redis).
- **JWKS and discovery are cacheable:** served from pre-serialized bytes with `Cache-Control` and a strong `ETag`,
  so downstream services and proxies revalidate with `If-None-Match` and get `304` without a body.
- **Background delivery scales with the instances:** every instance can run the outbox worker; claims use a lease
  in the database, so there is no leader election and no double delivery while a lease is held.

---

## 12. Testing

```bash
dotnet test                                              # everything
dotnet test tests/AuthService.UnitTests
dotnet test tests/AuthService.IntegrationTests
dotnet test --collect:"XPlat Code Coverage" --settings coverlet.runsettings --results-directory ./TestResults
dotnet reportgenerator -reports:"TestResults/**/coverage.cobertura.xml" -targetdir:coverage-report -reporttypes:"Html;TextSummary"
```

Latest run (27 Dec 2026; .NET SDK 10.0.405, runtime 10.0.16, macOS arm64, SQL Server 2025 + MongoDB + Redis 7
running locally; the same 290 tests also pass in GitHub Actions on Testcontainers, 0 skipped):

| Suite | Tests | Result |
|---|---|---|
| Unit (SQLite in-memory) | 179 | all passed |
| Integration, fast (TestServer + SQLite in-memory; Redis limiter with a fake store) | 100 | all passed |
| Integration, real infrastructure (TestServer + SQL Server 2025 + MongoDB + Redis) | 11 | all passed |
| **Total** | **290** | **0 failed, 0 skipped** |

Coverage (coverlet, merged with ReportGenerator, generated EF migrations excluded):
**94.6% line, 82.2% branch, 96.1% method.**

**Strategy**

- *Unit tests* use the real services wired against **in-memory SQLite** and an **in-memory distributed cache**, with
  `FakeTimeProvider` to move time (lockout cooldowns, token expiry, key rotation, TOTP steps). They cover: password
  policy, PBKDF2 hashing and re-hash, token hashing, JWT signing/validation (alg, `kid`, expiry, clock skew,
  tampering, `alg:none`, revocation, key rotation and unpublishing), refresh rotation, reuse detection, concurrent
  refresh, the absolute session lifetime, the revocation checks running concurrently, the transactional outbox
  (atomic with the change, encrypted payload, retry with backoff, dead letter, lease, purge, unknown types),
  session listing/revocation,  refresh, the absolute session lifetime, lockout maths, TOTP (drift, replay, recovery codes, step-up lockout), account flows, external-login linking rules
  (including the pre-account-takeover case), client credentials, introspection, validators and seeding.
- *Integration tests* boot the real API with `WebApplicationFactory` (TestServer) on in-memory SQLite: full
  register → verify → login → refresh → reuse → logout flow, logout-all, change/forgot/reset password, MFA enroll +
  login + recovery codes, RBAC (401/403/200), admin lock/unlock/roles/audit, key rotation + JWKS, lockout, rate
  limiting (429 + `Retry-After`, per-email limit on chunked requests, 413 for oversized bodies; the Redis limiter
  with a fake store: keys and windows, `Retry-After` from the TTL, sync path never counts, fallback to memory on a
  Redis error or a timeout and the 15 s retry delay, startup refused without a Redis connection string, the API
  still limiting with Redis unreachable), MFA step-up lockout (403), discovery + verifying our JWT with only the JWKS (like a downstream service),
  introspection, client credentials, revocation, external login (challenge redirect contains PKCE + state; the
  provider step is replaced by a fake handler), health, security headers, CORS, correlation id, OpenAPI, the
  sessions API (list, flag current, sign out a device, 404 for others), JWKS/discovery ETag + 304 (and a new ETag
  after key rotation), the real hosted outbox worker delivering an email, and sign-in while MongoDB is down (the
  audit event waits in the outbox). The fast suite drains the outbox after each request so assertions are
  deterministic; one test class runs the real `BackgroundService` instead.
- *Real-infrastructure tests* (`tests/AuthService.IntegrationTests/RealInfrastructure`, trait
  `Category=RealInfrastructure`) boot the same API on **real SQL Server and MongoDB**. Each run creates throw-away
  databases (`AuthService_IT_<id>`, `authservice_it_<id>`) and drops them afterwards. They check that the SQL Server
  migrations create the database and seed the admin; the full register → login → refresh → reuse → logout flow on
  SQL Server; that audit events land in MongoDB (not SQL), with standard UUIDs and BSON dates, and that the admin
  endpoint reads and filters them; the MongoDB indexes and the TTL value; `/health/ready` with both checks; SQL
  Server unique-index errors (2601/2627) mapped to `UniqueConstraintException`; and 8 concurrent registrations of the
  same email creating exactly one user. Since 27 Dec also: delivering the same audit event twice stores one
  MongoDB document (idempotent outbox handler). Since the 27 Dec round-2 pass they run with Redis too (cache, denylist and the Redis
  rate limiter), plus three Redis tests: **two API instances share one per-email limit** (2 attempts on A + 1 on B,
  then both get 429), every counter key has a TTL, and 50 concurrent increments of the Lua counter give exactly
  1..50 without restarting the window.
- **Two ways to run them.** Local fast path: the servers already running on the machine; the tests skip themselves
  (custom `[RealInfrastructureFact]` / `[RealRedisFact]`) when one is not reachable or no SQL password is available,
  so `dotnet test` stays green anywhere. Settings: `AUTHSERVICE_IT_SQL_PASSWORD` (or the API's user-secret
  `Database:Password`), optional `AUTHSERVICE_IT_SQL`, `AUTHSERVICE_IT_MONGO`, `AUTHSERVICE_IT_REDIS`. CI path:
  `AUTHSERVICE_IT_CONTAINERS=true` starts SQL Server 2025, MongoDB 8 and Redis 7 with **Testcontainers** (once per
  run, in parallel); nothing is skipped and a Docker problem fails the run instead of hiding the tests.

**Benchmarks** (`benchmarks/AuthService.Benchmarks`, BenchmarkDotNet 0.15.8, in-process toolchain, 3 warm-up + 10
measured iterations; Release build, Apple Silicon Mac, .NET 10.0.16). Each benchmark drives the real HTTP pipeline
(TestServer) or the real validator, on two stacks: **InMemory** = SQLite in-memory + in-memory cache (the service's
own CPU cost) and **Real** = local Docker SQL Server 2025 + Redis 7 + MongoDB (real network round trips). Mean per
operation, before (commit `f44f0df`) and after this pass (27 Dec):

```bash
dotnet run -c Release --project benchmarks/AuthService.Benchmarks -- --filter '*'   # needs the containers for "Real"
```

| Operation | Stack | Before | After | Allocated before / after |
|---|---|---:|---:|---|
| Validate access token (introspection path) | Real (Redis) | 691 us | **201 us** | 16.4 / 16.1 KB |
| Validate access token | InMemory | 19.8 us | 17.3 us | 13.5 / 13.1 KB |
| `GET /api/v1/users/me` (Bearer) | Real | 1,708 us | **1,093 us** | 235.9 / 214.8 KB |
| `GET /api/v1/users/me` (Bearer) | InMemory | 263 us | 174 us | 181.9 / 160.6 KB |
| `POST /api/v1/auth/refresh` (rotation) | Real | 3.47 ms | 3.09 ms | 296.4 / 281.9 KB |
| `POST /api/v1/auth/refresh` (rotation) | InMemory | 1.10 ms | 0.89 ms | 239.0 / 225.8 KB |
| `GET /.well-known/jwks.json` | InMemory | 20.3 us | 13.5 us | 19.8 / 19.4 KB |
| `GET /.well-known/openid-configuration` | InMemory | 16.8 us | 11.1 us | 21.6 / 19.9 KB |
| `POST /api/v1/auth/login` (PBKDF2 210k) | Real | 75.8 ms | 71.2 ms | 296.2 / 508.5 KB |
| `POST /api/v1/auth/login` (PBKDF2 210k) | InMemory | 65.3 ms | 64.6 ms | 236.2 / 238.2 KB |

Reading the numbers: the token-validation win is the concurrent revocation lookups (three Redis round trips become
one pipelined batch). Login is PBKDF2-bound by design; on the real stack it got about 4.6 ms faster because the
MongoDB audit insert left the request (the outbox worker does it), while allocations went up because the audit
event is now serialized into an outbox row. These are local before/after numbers, not production capacity figures.

**Load tests (k6)** in [`loadtests/`](loadtests/). `loadtests/run-local.sh` builds Release, starts the API on
`http://localhost:5090` against the local SQL Server 2025, MongoDB and Redis 7 (Docker) in separate load-test
databases, seeds a load-test admin, runs the scripts and stops the API. Rate limiting is off for the throughput runs
(`RATE_LIMITING=true` turns it on).

```bash
K6=/path/to/k6 loadtests/run-local.sh                       # smoke + read-heavy + login-refresh
RATE=60 loadtests/run-local.sh login-refresh.js             # sign-ins per second to offer
RATE_LIMITING=true loadtests/run-local.sh rate-limit.js     # 401 x10 then 429 with Retry-After
```

| Script | What it does | Thresholds |
|---|---|---|
| `smoke.js` | 1 user, 15 s: health, discovery, JWKS, login, `/users/me`, refresh | every check passes, 0 errors |
| `read-heavy.js` | ramp to 50 users, no think time: `GET /users/me` (Bearer) + JWKS | p95 `/users/me` < 200 ms, JWKS < 100 ms, errors < 1% |
| `login-refresh.js` | constant arrival rate (RATE/s, 45 s): login, `/users/me`, refresh | p95 login < 500 ms, refresh < 200 ms, errors < 1% |
| `rate-limit.js` | 15 wrong-password logins for one email | first 10 get 401, the rest 429 with `Retry-After` |

Measured on 27 Dec 2026 (k6 v2.4.0, Release build, API, databases and k6 on the same Apple M5 laptop with 10 cores,
so k6 competes with the API for CPU; one instance; local numbers, not production capacity):

| Run | Throughput | Latency | Errors |
|---|---|---|---|
| read-heavy, 50 users, rate limiting off | **8,997 req/s** | `/users/me` p95 **14.6 ms** (avg 9.2); JWKS p95 0.81 ms | 0% |
| read-heavy, rate limiting on, in-memory store | 8,265 req/s | `/users/me` p95 16.1 ms; JWKS p95 0.85 ms | 0% |
| read-heavy, rate limiting on, **Redis store** | 7,400 req/s | `/users/me` p95 15.3 ms; JWKS p95 3.4 ms (avg 1.74 vs 0.36) | 0% |
| login-refresh at 20 sign-ins/s | 20 it/s, 60 req/s | login p95 **77.9 ms** (avg 71.8); refresh p95 6.3 ms | 0% |
| login-refresh at 60 sign-ins/s | 59.8 it/s (3 dropped) | login p95 119.8 ms; refresh p95 18.3 ms | 0% |
| login-refresh at 100 sign-ins/s | 76.5 it/s, 1,011 dropped | login p95 2.87 s: **saturated**, thresholds failed | 0% |
| rate-limit (Redis store) | - | 401 x10, then 429 x5 with `Retry-After`; counters seen in Redis | - |

Reading them: one instance on this laptop sustains about 60 sign-ins per second (PBKDF2 at 210,000 iterations is about
70 ms of one core each, on purpose) and saturates between 60 and 100/s, where requests queue but none fail. Reads are
cheap: about 9,000 req/s at a p95 of 15 ms. The Redis rate limiter costs one pipelined round trip, visible on the
sub-millisecond JWKS call (+1.4 ms mean) and in throughput (-10% against the in-memory store in this run). Login
capacity therefore scales with CPU cores and instances, which is what the Helm chart's CPU-based autoscaler follows.

---

## 13. Deployment (Azure Ubuntu VM + nginx + TLS)

Everything for a single Ubuntu VM is in [`deploy/`](deploy/): see [`deploy/README-deploy.md`](deploy/README-deploy.md).
Nothing has been deployed yet; no Azure resources are created by this repo.

- `deploy/nginx-auth.shubhamserver.in.conf`: HTTP→HTTPS redirect, TLS 1.2/1.3, HSTS, edge `limit_req`,
  `X-Forwarded-*` headers, `/health/` only from localhost.
- TLS: `sudo certbot certonly --nginx -d auth.shubhamserver.in`, then enable the site; renewal is automatic.
- `deploy/authservice.service`: hardened systemd unit (non-root user, `ProtectSystem=strict`, env file with secrets).
- `deploy/deploy.sh docker|systemd`: build + start with Docker Compose, or publish to a timestamped release folder,
  switch a symlink, restart, wait for `/health/ready`, roll back automatically if it does not become healthy.

Production checklist: real SMTP, `Security__KnownProxies__0=127.0.0.1` (behind nginx), strong SQL Server password (`Database__Password`),
`Seed__AdminPassword` removed after first start, Redis persistence, backups of SQL Server (contains the encrypted
keys and the Data Protection key ring, so treat backups as secrets).

### Kubernetes with Helm

[`deploy/helm/authservice`](deploy/helm/authservice) is a Helm chart (lints clean with `helm lint --strict`; CI lints it
on every push; not installed on any cluster yet). What it sets up:

- **Deployment**: 2+ replicas, rolling update with `maxUnavailable: 0`, startup/liveness probes on `/health/live` and a
  readiness probe on `/health/ready` (SQL Server, MongoDB, Redis), replicas spread over nodes.
- **Pod security**: non-root (UID 1654, the `app` user of the chiseled image), read-only root file system with an
  `emptyDir` for `/tmp`, no privilege escalation, all capabilities dropped, `RuntimeDefault` seccomp, no service
  account token mounted.
- **HorizontalPodAutoscaler** on CPU (login is CPU-bound, see the k6 numbers) and a **PodDisruptionBudget**.
- **Configuration**: plain settings in a ConfigMap (with a checksum annotation, so pods roll when it changes), secrets
  only from an existing Kubernetes Secret named in `existingSecret` (create it yourself or with External Secrets).
  `RateLimiting__Store=Redis` by default, since there is more than one replica. Optional Ingress (TLS at the ingress).

```bash
kubectl create secret generic authservice-secrets \
  --from-literal=ConnectionStrings__Database='Server=...;Database=AuthService;User Id=...;Encrypt=True' \
  --from-literal=Database__Password='...' \
  --from-literal=ConnectionStrings__Redis='redis:6379,abortConnect=false' \
  --from-literal=Mongo__ConnectionString='mongodb://...'
helm upgrade --install auth deploy/helm/authservice \
  --set image.repository=<registry>/auth-service --set image.tag=<git sha> \
  --set existingSecret=authservice-secrets --set config.Jwt__Issuer=https://auth.example.com
```

Migrations: `Database__MigrateOnStartup` is `false` in the chart; run them as a release step (for example a Job or
`dotnet ef database update` from CI) so pods do not race at start-up.

---

## 14. Interview Q&A

**About this project**

1. **Walk me through the architecture.** Four projects (Clean Architecture): Domain (entities and rules such as
   lockout and token state), Application (use cases, DTOs, validators, interfaces), Infrastructure (EF Core on
   SQL Server, MongoDB audit store, JWT and key management, TOTP, email, Redis) and Api (minimal APIs, middleware, auth). Dependencies
   point inward, so the core logic is testable without HTTP or a real database.
2. **What happens when a user logs in?** Rate limit check, user lookup by normalized email, PBKDF2 verification (or a
   dummy one), lockout bookkeeping, email-verified check, MFA challenge if enabled, otherwise a 15-minute RS256 access
   token plus a 7-day opaque refresh token whose SHA-256 hash is stored, and an audit event (MongoDB).
3. **How does refresh-token reuse detection work?** Each refresh consumes the token and issues a new one in the same
   family. If a consumed token is presented again, someone has a copy, so all tokens in the family are revoked and
   the session id is denylisted for access tokens too. Both the attacker and the user must sign in again.
4. **How do you revoke a JWT before it expires?** After the signature check, `OnTokenValidated` checks Redis: the
   `jti` (one token), the `sid` (one session) and the user's security stamp (all tokens of a user). All entries
   expire by themselves within one access-token lifetime.
5. **How do other microservices validate your tokens?** They read `/.well-known/openid-configuration`, download
   `jwks.json`, pick the key whose `kid` matches the JWT header, and check `iss`, `aud`, `exp` and the RS256
   signature locally. An integration test does exactly this with only the JWKS.
6. **How does key rotation work?** `POST /api/v1/admin/keys/rotate` (or automatically every 90 days) creates a new
   RSA key; the old one stops signing but stays in JWKS for 24 h, longer than any access token lives, so nothing
   breaks. The `kid` is the RFC 7638 thumbprint.
7. **Why store signing keys in the database?** All instances must sign with the same key and see rotations. The
   private key is encrypted with Data Protection. In a larger system I would use Azure Key Vault (keys never leave
   the vault) and the same rotation logic.
8. **How did you prevent user enumeration?** Same 401 message for every login failure, dummy hashing for unknown
   emails, 202 with an identical body for register / forgot-password / resend, and the real owner gets an email
   instead of the caller getting a hint.
9. **How does lockout work, and can an attacker abuse it?** After N failures the account is locked; each lockout in
   a row doubles the cooldown up to a cap. Because it is temporary and capped, and login is rate limited per email,
   an attacker can only cause short delays. Password reset unlocks the account.
10. **How is MFA implemented?** RFC 6238 TOTP with Otp.NET: 160-bit secret, encrypted at rest, 30-second steps,
    ±1 step drift. The last used time step is stored so the same code can't be used twice. Login becomes two steps
    with a 5-minute single-use `mfa_token`. Ten recovery codes are shown once and stored hashed.
11. **How is external login secured?** Authorization code flow with PKCE (S256) and `state`, done by ASP.NET Core
    handlers. The callback only redirects to allow-listed URLs, and tokens are delivered through a one-time 60-second
    code that the app POSTs back, never in the URL. Accounts are auto-linked only by a provider-verified email.
12. **What is pre-account takeover and how did you handle it?** An attacker registers the victim's email with a
    password but can't verify it. Later the victim signs in with Google and gets linked to that account, which the
    attacker can still enter with the password. On linking I remove any password that was set before the email was
    verified.
13. **What does the client-credentials flow look like?** An admin registers a client and gets a secret once (only
    the hash is stored). The service posts `grant_type=client_credentials` with HTTP Basic auth and gets a short JWT
    with `client_id` and `scope` claims, without a refresh token. Requested scopes must be a subset of the allowed
    ones.
14. **What is introspection for if JWTs are self-contained?** Local validation can't know about revocation.
    Introspection (RFC 7662) tells a resource server whether a token is active *right now*, including the denylist
    and refresh-token state. Only registered clients may call it, and inactive tokens return just
    `{"active": false}`.
15. **How do you handle two refreshes at the same time?** An optimistic concurrency stamp on the refresh-token row:
    the second update affects 0 rows, EF throws, and I return `invalid_grant` without revoking the family (it's a
    race, not theft). A unit test reproduces it with two DbContexts.
16. **How did you test time-based logic?** Everything takes `TimeProvider`; tests inject `FakeTimeProvider` and
    advance it to expire tokens, end lockouts, step TOTP codes and age signing keys. JWT lifetime validation also
    uses the injected clock through a custom `LifetimeValidator`.
17. **How do tests run without Docker?** The fast suites use SQLite in-memory (shared-cache, kept alive by an open
    connection), an in-memory `IDistributedCache`, `WebApplicationFactory` for the HTTP pipeline, a capturing email
    sender, and a fake handler in place of the Google/GitHub cookie step. A separate category runs the same API on
    real SQL Server, MongoDB and Redis: locally it skips itself when they are not running; CI starts them with
    Testcontainers.
18. **What would break first under load, and how would you scale it?** `/login` CPU (PBKDF2 is slow on purpose),
    then the database. Scale instances horizontally (stateless), use Azure SQL / SQL Server with read replicas for admin
    queries, a MongoDB replica set (or Atlas) for the audit trail, Redis for revocation and the shared rate-limit counters
    (`RateLimiting:Store=Redis`). The k6 numbers in section 12 show the login ceiling per instance.
19. **How do you do observability?** Serilog JSON logs with a correlation id on every line, OpenTelemetry traces and
    metrics (custom counters: logins, lockouts, tokens issued, refresh reuse) exported over OTLP, liveness/readiness
    health checks, and a MongoDB audit trail for security events.
20. **What did you do to harden the HTTP layer?** HTTPS redirection, HSTS, strict CSP and other security headers,
    CORS allow-list, request body limit, ProblemDetails with no stack traces, forwarded headers trusted only from
    known proxies, `no-store` caching, and a non-root chiseled container image.

**Data stores (SQL Server + MongoDB)**

38. **Why two databases? Isn't that over-engineering?** Each store does what it is best at. Account data needs
    transactions, unique constraints and concurrency control (SQL Server). The audit trail is append-only, high
    volume, rarely read, has a retention period and loosely structured details (MongoDB with a TTL index). Keeping
    audit writes out of SQL Server also keeps the transactional tables small and their locks short. The code depends
    only on `IAuditLogRepository`, so a single-database setup still works by configuration.
39. **How do you keep SQL Server and MongoDB consistent without a distributed transaction?** I don't use 2PC. Since 27 Dec
    the audit events go through a transactional outbox: they are rows written in the same SQL transaction as the
    change, and a background worker copies them to MongoDB, idempotent by event id. A rolled-back change never
    produces an event, and a committed one is not lost while MongoDB is down (the login still succeeds; the worker
    retries with backoff). The cost is eventual consistency for the admin audit view.
40. **Which MongoDB indexes did you create and why?** `{userId: 1, occurredAt: -1}` for "this user's history, newest
    first"; `{eventType: 1, occurredAt: -1}` for "all lockouts / token reuse events"; and a TTL index on
    `occurredAt` (`expireAfterSeconds` = retention) so MongoDB deletes old events itself. They are created
    idempotently at startup and checked by a test against a real MongoDB.
41. **How are GUIDs and dates stored in MongoDB?** GUIDs as standard BSON UUIDs (binary subtype 4, set explicitly with
    `GuidRepresentation.Standard`) so any driver or `mongosh` reads them the same way; times as BSON UTC dates, which
    the TTL index requires.
42. **How do you handle the database password?** It is never in the repo or in the connection string in config. The
    connection string has no password; `Database:Password` comes from `dotnet user-secrets` in development, a
    git-ignored `appsettings.Local.json`, or an environment variable / secret store in production, and is merged
    with `SqlConnectionStringBuilder` at startup.
43. **How does the schema get created on SQL Server?** EF Core migrations (one SQL Server migration set).
    `Database.Migrate()` creates the database if it does not exist and applies pending migrations at startup when
    `Database:MigrateOnStartup` is on (dev and simple deployments). In larger setups I would run the migration
    as a separate pipeline step (`dotnet ef migrations bundle`) and keep the flag off.
44. **How do you translate SQL Server errors?** The unit of work catches `DbUpdateException` and checks the inner
    `SqlException.Number`: 2601/2627 (unique index / constraint) become a domain-level `UniqueConstraintException`,
    used for example when two registrations of the same email race. `DbUpdateConcurrencyException` becomes a
    concurrency conflict (refresh-token rotation race). The SQL Server provider also has `EnableRetryOnFailure` for
    transient errors.
45. **How do you test against real databases without making the test suite fragile?** A separate test category
    (`Category=RealInfrastructure`) uses throw-away databases per run and drops them afterwards. A custom `[Fact]`
    attribute checks that the servers are reachable and skips the tests with a clear reason if they are not, so
    laptops without the servers still get a green, fast run. In CI, `AUTHSERVICE_IT_CONTAINERS=true` starts SQL
    Server, MongoDB and Redis with Testcontainers, so nothing is skipped there.

**Hardening (25 Dec 2026)**

46. **Can a user stay signed in forever by refreshing?** Not any more. The refresh window is sliding (7 days), but
    every token carries the session start, and no token can expire later than 30 days after it. An EF Core migration
    added the column and backfilled existing rows from `CreatedAtUtc` so live sessions were not cut off.
47. **Is MFA brute-forceable anywhere?** The login step always counted towards the lockout. The step-up checks
    (disable MFA, regenerate recovery codes) did not, so a stolen access token could guess the code. Now every TOTP
    check shares the account lockout, the endpoints are rate limited, and failures are audited (`mfa.step_up_failed`).
48. **How can a rate limiter be bypassed?** One way I found in my own code: the per-email limit needs the email from
    the body, and the middleware skipped requests without a `Content-Length` header (chunked) or with a padded body.
    Fix: always read up to 16 KB, refuse larger bodies with 413. The tests simulate Kestrel's null
    `Content-Length`, because the in-memory TestServer always fills it in.
49. **What is a transactional outbox, and why did you need one?** Saving to SQL and then sending an email (or writing
    to MongoDB) is a dual write: either step can fail on its own. With an outbox, the email or audit event is a row
    written in the same transaction as the change, and a background worker delivers it afterwards with retries. A
    rolled-back change sends nothing; a committed change cannot lose its side effect. It also takes SMTP latency
    off the request path.
50. **How do several instances share the outbox without delivering a message twice?** Each worker claims a batch with
    one atomic `UPDATE` that sets a lease (`LockedUntilUtc` + its own `LockId`) only on rows that are still free, then
    reads back the rows carrying its `LockId`. If a worker crashes, its lease expires and another instance retries.
    Delivery is still at-least-once overall, so the MongoDB handler is idempotent (event id = `_id`).
51. **What did you optimize, and how do you know it helped?** I measured first with BenchmarkDotNet over the real
    HTTP pipeline, on SQLite and on local SQL Server + Redis + MongoDB. The biggest win was running the three Redis
    revocation lookups concurrently: token validation went from 691 to 201 us on real Redis. JWKS/discovery are
    pre-serialized with an ETag (about 15-35% faster per request, plus 304s for clients), and compiled EF queries plus
    caching the validation configuration per key set took `/users/me` on SQL Server from 1.71 ms to 1.09 ms.
    Login stayed at about 64 ms because PBKDF2 is meant to be slow.
52. **Ever hit a bug caused by an optimization?** Yes: EF Core compiled queries. A static compiled query binds to the
    provider it first ran on. My tests run SQLite and SQL Server in one process, so registration on SQL Server
    returned 500, but only when the SQLite tests happened to run first. I keep one compiled query per provider now,
    and the full suite runs both stores together every time.
53. **How does a user sign out a lost phone?** `GET /api/v1/users/me/sessions` lists the sessions (one per
    refresh-token family) with IP, user agent and last activity; `DELETE /api/v1/users/me/sessions/{id}` revokes that
    family and puts its `sid` on the denylist, so even the phone's current access token stops working at once.
54. **Your rate limiter is in memory. What happens with 5 instances?** Each instance counts on its own, so an attacker
    gets about 5x the limit. With `RateLimiting:Store=Redis` the counters are shared: a Lua script per window does
    `INCR` and sets the expiry on the first hit, atomically, and returns the count and the TTL (that becomes
    `Retry-After`). A test runs two API instances against one Redis and shows the per-email limit holding across
    both.
55. **And if Redis goes down?** The limiter must not become "no limit" or turn every request into a 5-second
    timeout. Any Redis error or an answer slower than 250 ms sends that request to the same limits in memory, and
    Redis is skipped for 15 s before it is tried again. There is a metric for it. Per instance is weaker than global,
    but much better than nothing, and the account lockout in the database still holds.
56. **How do you run real-database tests in CI?** Testcontainers. One environment variable switches the
    real-infrastructure tests from "use the local servers" to "start SQL Server, MongoDB and Redis containers"
    (once per run, in parallel). CI pre-pulls the images while it builds; the test job takes about 18 s longer and
    11 end-to-end tests that used to be skipped now run on every push.
57. **How much load can one instance take?** I measured it with k6 on my laptop: about 9,000 req/s for token-checked
    reads at a p95 of 15 ms, and about 60 sign-ins per second before login latency climbs, because each login is
    about 70 ms of PBKDF2 on one core. So login capacity is CPU: scale out on CPU, which is what the Helm chart's
    autoscaler does. Those are local numbers with k6 on the same machine, not a production figure.

**Auth concepts**

21. **JWT vs server-side sessions?** Sessions keep state on the server (easy revocation, a lookup per request).
    JWTs are self-contained (no lookup, works across services) but hard to revoke. I use short JWTs plus server-side
    refresh tokens and a tiny denylist: the scalability of JWTs with most of the control of sessions.
22. **OAuth 2.0 vs OpenID Connect?** OAuth 2.0 is delegated *authorization* (access tokens for APIs). OIDC is an
    identity layer on top: the ID token, the userinfo endpoint and discovery, for *authentication*. My service uses
    OAuth flows and publishes OIDC-style discovery/JWKS; it is not a full OpenID Provider (no `/authorize` or ID
    tokens, see limitations).
23. **What problem does PKCE solve?** The authorization code can be intercepted (by a malicious app on the device,
    logs, or the referrer). With PKCE the client sends a hash of a secret at the start and the secret itself when
    exchanging the code, so a stolen code alone is worthless.
24. **What is the `state` parameter for?** CSRF protection for the redirect: the client checks that the callback
    belongs to a login it started, so an attacker can't log the victim into the attacker's account.
25. **Where should a browser app store tokens, and what about XSS?** Anything JavaScript can read (localStorage) can
    be stolen by XSS. Better options: keep the access token in memory and the refresh token in an `HttpOnly`,
    `Secure`, `SameSite` cookie via a backend-for-frontend, plus a strong CSP. Short access-token lifetime and refresh
    rotation limit the damage if a token does leak.
26. **CSRF: when does it matter?** When the browser sends credentials automatically (cookies). Bearer tokens in
    headers aren't sent automatically, so this API isn't CSRF-prone. If tokens move into cookies, add `SameSite`,
    anti-forgery tokens or Origin checks.
27. **Why RS256 over HS256?** Asymmetric: only the auth service can sign; everyone can verify with the public key. With
    HS256 every verifier holds the signing secret. RS256 also allows JWKS and rotation without sharing secrets.
28. **What is the "alg: none" / algorithm confusion attack?** An attacker changes the header to `none` or to `HS256`
    and signs with the public key as an HMAC secret. Defence: pin the accepted algorithms (I accept only RS256) and
    use proper key types. Both cases are covered by tests.
29. **What claims should an access token have?** `iss`, `aud`, `exp`, `iat`/`nbf`, `sub`, `jti`, plus authorization
    data (roles/permissions/scope). Keep it small and never put secrets or sensitive personal data in it, because
    anyone can base64-decode it.
30. **Why is the refresh token opaque and not a JWT?** Only the auth server reads it, it must be revocable and
    single-use, and a random string reveals nothing. A database lookup on refresh (every 15 minutes per user) is cheap.
31. **Hashing vs encryption for secrets?** Hash when you only need to *compare* (passwords, tokens, client secrets).
    Encrypt when you need the value back (TOTP secret, private signing key). I do both, each where it fits.
32. **Why a slow hash for passwords?** Human passwords have low entropy; a fast hash lets an attacker test billions of
    guesses per second offline. PBKDF2/bcrypt/Argon2 make each guess expensive, and a per-password salt prevents
    rainbow tables.
33. **What is token introspection vs revocation (RFC 7662 vs 7009)?** Introspection asks "is this token active and
    what are its claims?". Revocation tells the server "invalidate this token". I implement both.
34. **Roles vs permissions (RBAC)?** Roles are groupings for people; permissions are what code checks. Checking
    permissions (`users:read`) instead of role names means new roles need no code changes.
35. **What does "stateless" really mean here?** No request depends on memory of a specific instance. State exists, in
    shared stores (SQL Server/MongoDB/Redis), so instances can be added, removed or restarted freely.
36. **What is clock skew and why allow it?** Servers' clocks differ slightly; a small tolerance (30 s) avoids
    rejecting fresh tokens as "not yet valid" or just-expired tokens on another node.
37. **Why email verification before login?** It proves ownership of the address, prevents accounts being squatted
    with someone else's email, and makes password-reset emails go to the right person.

---

## 15. Known limitations and future improvements

Honest limitations (by design or not yet done):

- **Not a full OpenID Provider:** there is no `/authorize` endpoint and no ID tokens; the discovery document
  advertises only what exists (token, introspection, revocation, userinfo, JWKS). Google/GitHub are used as upstream
  identity providers.
- **External login is tested with a fake provider step.** The redirect (PKCE + state) is tested against the real
  handlers, but no test talks to real Google/GitHub (that needs real client ids and a browser).
- **Rate limits are per instance by default** (in-memory). `RateLimiting:Store=Redis` shares them; while Redis is
  down they fall back to per instance. Fixed windows allow a burst of up to 2x the limit across a window boundary.
- **Outbox delivery is at-least-once.** A MongoDB audit event is stored exactly once (idempotent insert), but an
  email can, rarely, be sent twice if the process dies after the mail server accepted it and before the message was
  marked processed. Messages that reach the attempt limit are parked as `Failed`; there is no admin endpoint to
  list or replay them yet (they are visible in the `outbox_messages` table and in the error log).
- **Admin audit reads are eventually consistent** with MongoDB configured: a new event appears after the outbox
  worker copied it (normally milliseconds; longer while MongoDB is down).
- **The compose stack has not been run end to end**; the local SQL Server and MongoDB used for development and the
  real-infrastructure tests are separate containers. CI builds the image.
- **Benchmarks and load tests are local numbers** (one laptop, k6 on the same machine as the API, local Docker
  containers), useful for comparisons, not as production capacity figures. k6 is not run in CI.
- **The Helm chart has not been installed on a cluster yet**; it is linted (`helm lint --strict`) and its rendered
  manifests were reviewed, nothing more.
- **No Docker `HEALTHCHECK` in the image.** The chiseled runtime image has no shell or curl to run one; the
  orchestrator (compose, Kubernetes, a load balancer) should probe `/health/live` and `/health/ready` instead.
- **The step-up lockout can be triggered by someone holding a stolen access token**, locking the real user out
  for the (short, capped) cooldown. This is the usual lockout trade-off; the alternative is unlimited guessing.

Future improvements:

- Azure Key Vault (or HSM) for signing keys and Data Protection keys; managed identity for secrets.
- Argon2id password hashing behind the existing `IPasswordHasher` interface; check passwords against the
  HaveIBeenPwned k-anonymity API instead of a small built-in list.
- WebAuthn / passkeys as a second factor or passwordless login.
- Full OIDC provider (authorization endpoint, ID tokens, consent), e.g. by adopting OpenIddict.
- Admin endpoints to list and replay `Failed` outbox messages; outbox metrics on a dashboard.
- Device names for sessions (parse the user agent) and a "new sign-in from a new device" email.
- Per-tenant rate limits and a sliding-window variant; CAPTCHA after repeated failures.
- A k6 run in CI against the compose stack (smoke on every push, load nightly); a migration Job in the Helm chart.
- Install the Helm chart on a real cluster (AKS) or Azure Container Apps; blue-green releases.

---

## 16. How I used AI coding agents (Claude Code) to build this

I built this project with an AI coding agent (Claude Code, in the terminal) as a pair programmer. This is how I
work with it, written down so I can walk through it honestly:

- **I set the scope and the constraints first.** For example: .NET 10 only, Clean Architecture with dependencies
  pointing inwards, no secrets in git, every feature must have tests, and the README may only describe what exists
  and is tested.
- **The agent writes drafts; I review every diff.** It is fast at scaffolding (projects, DI wiring, endpoints,
  EF Core configuration, test fixtures) and at the first version of a feature. I read the changes before keeping
  them and ask for changes when the design, naming or security reasoning is not right.
- **Tests are the contract, not the agent's word.** Every change runs `dotnet build` (warnings are errors) and
  `dotnet test`. For bug fixes I make sure the new test fails against the old code and passes against the fix; a
  test that passes either way proves nothing. In the 25 Dec hardening pass, the first version of the chunked-request
  rate-limit test passed even against the old code, and checking that is how we found that the in-memory TestServer
  always sets `Content-Length` (Kestrel does not for chunked requests). The test now simulates Kestrel.
- **Security reasoning stays with me.** The agent is good at listing candidate issues (token handling, lockout,
  rate limiting, timing). I decide which ones are real and what the trade-off is, and the README section
  "Design decisions and trade-offs" records those decisions.
- **Small, reviewable commits.** Each fix is its own commit with the reason in the message, so `git log` explains
  why the code looks the way it does.
- **What I would not delegate:** choosing the security model, accepting a change I don't understand, or claiming
  a feature works without a test that proves it.

Every pass is listed in [`docs/CHANGE_HISTORY.md`](docs/CHANGE_HISTORY.md); the latest one in detail is
[`docs/IMPROVEMENTS_2026-12-27.md`](docs/IMPROVEMENTS_2026-12-27.md).
