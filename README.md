# AuthService: Authentication Microservice (.NET 10)

A production-style authentication and authorization microservice written in C# on **.NET 10 / ASP.NET Core 10**.
It handles registration, login, MFA, token issuing and revocation for other services, and publishes its public keys
so those services can check tokens on their own.

Author: **Shubham Sharma**. License: MIT.

> Status: code complete, **232 automated tests passing (153 unit + 79 integration), 93.3% line coverage,
> 80.3% branch coverage**, build has 0 warnings with warnings-as-errors. Not deployed yet; the `deploy/` folder holds
> ready-to-use (but so far unused) scripts for an Ubuntu VM.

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

---

## 1. What it does

| # | Feature | How (short) |
|---|---------|-------------|
| 1 | Registration | Email + password, password policy (length, character classes, built-in common/breached list, "no email inside password") |
| 2 | Password hashing | ASP.NET Core Identity `PasswordHasher` = PBKDF2-HMAC-SHA512, 210,000 iterations, random salt; auto re-hash on login when parameters change |
| 3 | Email verification | Single-use, 24 h, random token; only its SHA-256 hash is stored; console sender (dev) or SMTP (MailKit) |
| 4 | Login | Short-lived **RS256 JWT** access token (15 min) + opaque **refresh token** (7 days, stored hashed) |
| 5 | Refresh rotation + reuse detection | Every refresh consumes the old token; replaying a used token revokes the whole session ("token family") |
| 6 | Logout / logout everywhere | Revokes the session's refresh tokens, denylists the access token (`jti`) and the session (`sid`) |
| 7 | Access-token revocation | Redis (or in-memory) denylist of `jti`/`sid` + per-user **security stamp** checked on every request |
| 8 | Forgot / reset password | Single-use 30 min hashed token; reset revokes every session and unlocks the account |
| 9 | Change password | Needs the current password; ends every session |
| 10 | MFA (TOTP, RFC 6238) | Enroll, confirm, login challenge, disable; 10 hashed recovery codes; replay protection; secret encrypted at rest |
| 11 | Account lockout | 5 failures (configurable), exponential cooldown (1, 2, 4... min, capped); generic errors so emails can't be enumerated |
| 12 | RBAC | Roles hold permissions; endpoints require permissions via policies; admin API to list/lock/unlock users and assign/remove roles |
| 13 | Google & GitHub login | OAuth 2.0 authorization code + **PKCE** + **state** via ASP.NET Core handlers; links or creates the local user, then issues our own tokens |
| 14 | OIDC discovery + JWKS | `/.well-known/openid-configuration` and `/.well-known/jwks.json` with `kid`; key rotation keeps old keys published |
| 15 | Introspection + userinfo | RFC 7662 `/oauth/introspect` (client-authenticated) and `/api/v1/users/me` |
| 16 | Client credentials | `/oauth/token` with `client_credentials` and `refresh_token`; machine clients with hashed secrets; `password` grant deliberately refused |
| 17 | Rate limiting | Built-in ASP.NET Core RateLimiter: global per IP + per-IP and per-email limits on login/register/forgot-password/token |
| 18 | Hardening | HTTPS redirection + HSTS, security headers, CORS from config, request size limits, ProblemDetails (RFC 7807) everywhere, FluentValidation |
| 19 | Observability | Serilog JSON logs, correlation id, OpenTelemetry traces + metrics (OTLP optional), `/health/live` and `/health/ready` |
| 20 | Audit log | Table of security events (login ok/failed, lockout, password/MFA changes, token reuse, admin actions) + admin query API |
| 21 | Database | EF Core 10; PostgreSQL migrations (applied on start only if a flag is set); SQLite for tests and no-Docker runs; admin seeded from env vars |
| 22 | API docs | OpenAPI document + Scalar UI with the Bearer scheme configured |
| 23 | Configuration | Options pattern with validation **on startup** (bad config = app refuses to start) |

Also included: token revocation endpoint (RFC 7009, `/oauth/revoke`), Dockerfile (multi-stage, chiseled, non-root),
docker-compose (API + Postgres + Redis + MailHog), nginx/systemd/deploy script for an Ubuntu VM, GitHub Actions CI.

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
    end

    PG[(PostgreSQL<br/>users, tokens, keys,<br/>audit, DataProtection keys)]
    RD[(Redis<br/>jti / sid denylist,<br/>security stamps)]
    IDP[Google / GitHub]
    OTEL[OTLP collector]

    SPA -->|HTTPS JSON| API
    SVC -->|/oauth/token, /oauth/introspect, JWKS| API
    API --> APP --> DOM
    INF --> APP
    API --> INF
    INF --> PG
    INF --> RD
    API -->|OAuth code + PKCE| IDP
    API -.->|traces, metrics| OTEL
```

Request pipeline (order matters):

`ForwardedHeaders -> CorrelationId -> Serilog request log -> ExceptionHandler/ProblemDetails -> SecurityHeaders -> HSTS -> HttpsRedirection -> Routing -> CORS -> (email peek for rate limit) -> RateLimiter -> Authentication -> Authorization -> Endpoint (+ FluentValidation filter)`

**Stateless API:** no session state in memory. Everything that must be shared lives in PostgreSQL (users, refresh
tokens, signing keys, Data Protection key ring) or Redis (revocation lists). Any instance can serve any request.

---

## 3. Tech stack

| Area | Choice | Version |
|------|--------|---------|
| Runtime / SDK | .NET 10 (`net10.0`), C# 14 | SDK pinned in `global.json` to 10.0.404 with `rollForward: latestFeature`; built and tested with SDK **10.0.405** / runtime **10.0.16** |
| Web | ASP.NET Core Minimal APIs | 10.0 |
| ORM | EF Core | 10.0.16 |
| Databases | PostgreSQL (Npgsql provider 10.0.4); SQLite for tests/local | Postgres 17 in compose |
| Cache | Redis via `Microsoft.Extensions.Caching.StackExchangeRedis` | 10.0.16, Redis 7 |
| Tokens | `Microsoft.IdentityModel.JsonWebTokens` (RS256) | 8.25.0 |
| Password hashing | ASP.NET Core Identity `PasswordHasher` (PBKDF2) | 10.0 |
| MFA | Otp.NET | 1.4.1 |
| Validation | FluentValidation | 12.2.0 |
| External login | `Microsoft.AspNetCore.Authentication.Google`, `AspNet.Security.OAuth.GitHub` | 10.0.16, 10.1.0 |
| Email | MailKit | 5.0.0 |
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
auth-microservice/
├── AuthService.sln
├── global.json                 # .NET SDK 10.0.404, rollForward latestFeature
├── Directory.Build.props       # net10.0, nullable, warnings as errors, analyzers
├── Directory.Packages.props    # central package versions
├── dotnet-tools.json           # dotnet-ef, reportgenerator (local tools)
├── coverlet.runsettings        # coverage settings (excludes generated migrations)
├── Dockerfile, .dockerignore, docker-compose.yml, .env.example
├── .github/workflows/ci.yml    # restore, build, test + coverage, docker build
├── deploy/                     # nginx site, systemd unit, deploy.sh, env example, VM guide
├── docs/RESUME_SNIPPET.md
├── src/
│   ├── AuthService.Domain/          # User, Role, RefreshToken, OneTimeToken, RecoveryCode,
│   │                                # ExternalLogin, ServiceClient, AuditLog, SigningKey, LockoutPolicy
│   ├── AuthService.Application/     # services (Authentication, Account, Mfa, ExternalLogin,
│   │   │                            # ClientCredentials, Introspection, Admin, UserProfile),
│   │   ├── Abstractions/            # repository + security interfaces
│   │   ├── Security/                # PasswordPolicy (+ common-passwords.txt), SecureToken, RecoveryCodes
│   │   ├── Validation/              # FluentValidation validators
│   │   └── Dtos/, Options/, Common/ # requests/responses, options, Result/Error, telemetry
│   ├── AuthService.Infrastructure/
│   │   ├── Persistence/             # AuthDbContext, entity configs, repositories, UnitOfWork,
│   │   │                            # DatabaseInitializer (migrate + seed), Migrations/ (Postgres)
│   │   ├── Tokens/                  # SigningKeyStore (rotation), JwtTokenService, revocation store
│   │   ├── Security/                # IdentityPasswordHasher, TotpService, DataProtection protector
│   │   └── Email/                   # Console + SMTP senders
│   └── AuthService.Api/
│       ├── Program.cs               # pipeline
│       ├── Endpoints/               # Auth, Mfa, Users, Admin, OAuth, WellKnown, ExternalAuth
│       ├── Security/                # JwtBearer setup, rate limiting, security headers, policies
│       ├── Observability/           # correlation id, health writer, Redis health check
│       └── Configuration/, Http/    # options, DI wiring, OpenAPI, ProblemDetails mapping, validation filter
└── tests/
    ├── AuthService.UnitTests/        # 153 tests
    └── AuthService.IntegrationTests/ # 79 tests (WebApplicationFactory + SQLite in-memory)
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

### Option A: without Docker (SQLite + in-memory cache)

`appsettings.Development.json` already switches to SQLite, the console email sender and an in-memory cache.

```bash
dotnet tool restore
dotnet run --project src/AuthService.Api --launch-profile http
# API:      http://localhost:5080
# API docs: http://localhost:5080/scalar   (OpenAPI JSON at /openapi/v1.json)
```

Emails (verification/reset links) are printed to the console log in Development.
A dev admin is seeded: `admin@example.com` / `CHANGE-ME-Placeholder-1!` (placeholder, dev only).

### Option B: with Docker (PostgreSQL + Redis + MailHog)

```bash
cp .env.example .env        # set POSTGRES_PASSWORD and SEED_ADMIN_PASSWORD at least
docker compose up --build
# API:     http://localhost:8080   (Scalar at /scalar)
# MailHog: http://localhost:8025   (see the verification emails)
```

Migrations are applied on start (`Database__MigrateOnStartup=true` in compose).

> Docker was not available on the machine where this was built, so the Dockerfile and compose file are written to
> standard patterns but have not been run locally. CI builds the Docker image on every push.

### Useful commands

```bash
dotnet build                                   # 0 warnings expected (warnings are errors)
dotnet test                                    # all tests, no Docker needed
dotnet ef migrations add <Name> -p src/AuthService.Infrastructure -s src/AuthService.Infrastructure -o Persistence/Migrations
```

---

## 6. Configuration

All settings use the options pattern and are **validated at startup** (`ValidateDataAnnotations` + `ValidateOnStart`).
In environment variables use `__` for nesting, e.g. `Jwt__Issuer`. Secrets go in environment variables or
`dotnet user-secrets`, never in git. `appsettings.Development.json` contains placeholders only.

| Key (env var form) | Default | Meaning |
|---|---|---|
| `ConnectionStrings__Database` | (empty) | Postgres or SQLite connection string |
| `ConnectionStrings__Redis` | (empty) | Redis connection; empty = in-memory cache (single instance only) |
| `Database__Provider` | `Postgres` | `Postgres` or `Sqlite` |
| `Database__MigrateOnStartup` | `false` | Apply migrations (Postgres) / create schema (SQLite) on start |
| `Jwt__Issuer` | `https://auth.shubhamserver.in` | `iss` claim and base URL in discovery |
| `Jwt__Audience` | `shubhamserver-api` | `aud` claim |
| `Jwt__AccessTokenLifetimeMinutes` | `15` | Access token lifetime |
| `Jwt__RefreshTokenLifetimeDays` | `7` | Refresh token lifetime |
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
| `RateLimiting__GlobalPerIpPerMinute` | `600` | Whole API, per IP |
| `RateLimiting__{Login,Register,ForgotPassword,Token}__{PerIpPermitLimit,PerEmailPermitLimit,WindowSeconds}` | see appsettings | Per-endpoint limits |
| `ExternalAuth__Google__ClientId/ClientSecret` | (empty) | Google is enabled only when both are set |
| `ExternalAuth__GitHub__ClientId/ClientSecret` | (empty) | GitHub is enabled only when both are set |
| `ExternalAuth__AllowedReturnUrls__0..n` | none | Front-end URLs allowed after external login |
| `OpenTelemetry__ServiceName` / `OtlpEndpoint` | `auth-service` / empty | OTLP exporter (gRPC) when set |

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
curl $B/health/ready     # database (+ Redis when configured) reachable
```

---

## 8. How the main flows work

### 8.1 Login (with lockout and anti-enumeration)

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant A as AuthService
    participant DB as PostgreSQL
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
    participant DB as PostgreSQL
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
    participant M as Email
    participant R as Redis
    C->>A: POST /forgot-password {email}
    A-->>C: 202 (same answer whether or not the email exists)
    A->>A: invalidate older reset tokens, store SHA-256 of a new one (30 min)
    A->>M: link https://frontend/reset-password?token=...
    C->>A: POST /reset-password {token, newPassword}
    A->>A: token usable? password passes policy (incl. not containing the email)?
    A->>A: new PBKDF2 hash, new security stamp, clear lockout, mark email verified, consume token
    A->>A: revoke every refresh token of the user
    A->>R: publish new security stamp -> every old access token is rejected now
    A->>M: "your password was changed"
    A-->>C: 200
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

**PKCE + state for external login.** `state` stops CSRF on the callback (an attacker cannot make you log in as them).
PKCE (`code_challenge` = SHA-256 of a secret `code_verifier`) means an intercepted authorization code is useless
without the verifier. PKCE is recommended even for confidential clients by OAuth 2.1.

**No password grant.** The Resource Owner Password Credentials grant makes a client handle the user's password,
cannot support MFA or external providers properly, trains users to type passwords into third-party apps, and is
removed in OAuth 2.1. Users sign in through `/api/v1/auth/login`; machines use `client_credentials`.

**Lockout vs enumeration.** Lockout stops online guessing, but a "your account is locked" message would confirm the
account exists. So every failure (unknown email, wrong password, locked, disabled) returns the same 401 text, and
unknown emails still pay for a dummy password hash so timing does not leak either. Registration and forgot-password
always return 202 with the same body; the real owner gets an email instead. Lockout has an exponential, capped
cooldown so an attacker cannot lock someone out forever (and per-email rate limits slow down the attempt).

**Keys and secrets.** Signing keys live in the database (private key encrypted with ASP.NET Core Data Protection),
so every instance signs with the same key and rotation is one API call. The Data Protection key ring itself is stored
in the database too. In a bigger setup these would move to Azure Key Vault or an HSM.

**Result objects instead of exceptions for expected failures.** Wrong passwords are normal events, not exceptional
ones. Services return `Result<T>`; the API maps them to ProblemDetails. Exceptions are kept for real bugs and are
turned into a generic 500 by the global exception handler (no stack traces leak).

**Minimal APIs + services instead of MediatR.** The use cases are straightforward; a plain service per area keeps
the code easy to read and debug. MediatR/CQRS can be introduced if cross-cutting pipelines grow.

---

## 10. Security checklist (OWASP ASVS highlights)

| ASVS area | What is in place |
|---|---|
| V2 Authentication | Min 10 chars, max 128, character classes, built-in breached/common list, no email in password; PBKDF2-SHA512 210k iterations; lockout with exponential cooldown; generic errors; dummy hash for unknown users; TOTP MFA with replay protection and hashed recovery codes; notification email on password change and on duplicate registration |
| V3 Session management | Short JWTs; rotating refresh tokens with reuse detection; logout and logout-all revoke server-side state; all sessions end on password change/reset and admin lock |
| V4 Access control | Deny by default (default policy requires a user token); permission-based policies; admin cannot lock themselves or drop their own Admin role; machine tokens cannot call user endpoints |
| V5 Validation | FluentValidation on every body; request size limit; JSON only (OAuth endpoints form only, otherwise 415) |
| V6 Cryptography | RS256 (2048-bit RSA) with `kid`; only RS256 accepted (no `alg: none`, no HS/RS confusion); CSPRNG for every token; constant-time comparisons; secrets encrypted at rest |
| V7 Errors and logging | RFC 7807 everywhere; no stack traces to clients; structured JSON logs; audit table; tokens never logged (outside the Development console email sender) |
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
- **Key distribution:** signing keys live in Postgres; each instance caches them for 60 s. A token with an unknown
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
- **Rate limiting caveat:** the built-in RateLimiter is per instance. With N instances the effective limit is about
  N times higher. The global backstop is the database-backed lockout; nginx also has `limit_req`. For strict global
  limits use a Redis-backed limiter or an API gateway.
- **Password hashing is CPU-bound** (by design). Scale out CPU or lower nothing: it is the main cost of `/login`.

---

## 12. Testing

```bash
dotnet test                                              # everything
dotnet test tests/AuthService.UnitTests
dotnet test tests/AuthService.IntegrationTests
dotnet test --collect:"XPlat Code Coverage" --settings coverlet.runsettings --results-directory ./TestResults
dotnet reportgenerator -reports:"TestResults/**/coverage.cobertura.xml" -targetdir:coverage-report -reporttypes:"Html;TextSummary"
```

Latest run (.NET SDK 10.0.405, runtime 10.0.16, macOS arm64):

| Suite | Tests | Result |
|---|---|---|
| Unit | 153 | all passed |
| Integration | 79 | all passed |
| **Total** | **232** | **0 failed, 0 skipped** |

Coverage (coverlet, merged with ReportGenerator, generated EF migrations excluded):
**93.3% line, 80.3% branch, 95.6% method.** Per assembly (line): Domain 97.6%, Application 93.3%,
Api 92.7%, Infrastructure 92.1%.

**Strategy**

- *Unit tests* use the real services wired against **in-memory SQLite** and an **in-memory distributed cache**, with
  `FakeTimeProvider` to move time (lockout cooldowns, token expiry, key rotation, TOTP steps). They cover: password
  policy, PBKDF2 hashing and re-hash, token hashing, JWT signing/validation (alg, `kid`, expiry, clock skew,
  tampering, `alg:none`, revocation, key rotation and unpublishing), refresh rotation, reuse detection, concurrent
  refresh, lockout maths, TOTP (drift, replay, recovery codes), account flows, external-login linking rules
  (including the pre-account-takeover case), client credentials, introspection, validators and seeding.
- *Integration tests* boot the real API with `WebApplicationFactory` (TestServer) on in-memory SQLite: full
  register → verify → login → refresh → reuse → logout flow, logout-all, change/forgot/reset password, MFA enroll +
  login + recovery codes, RBAC (401/403/200), admin lock/unlock/roles/audit, key rotation + JWKS, lockout, rate
  limiting (429 + `Retry-After`), discovery + verifying our JWT with only the JWKS (like a downstream service),
  introspection, client credentials, revocation, external login (challenge redirect contains PKCE + state; the
  provider step is replaced by a fake handler), health, security headers, CORS, correlation id, OpenAPI.
- **No Docker or real Postgres/Redis is needed for tests.** The Postgres migration is generated with EF Core 10 but
  is not executed by the test suite (SQLite uses `EnsureCreated`).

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

Production checklist: real SMTP, `Security__KnownProxies__0=127.0.0.1` (behind nginx), strong `POSTGRES_PASSWORD`,
`Seed__AdminPassword` removed after first start, Redis persistence, backups of Postgres (contains the encrypted
keys and the Data Protection key ring, so treat backups as secrets).

---

## 14. Interview Q&A

**About this project**

1. **Walk me through the architecture.** Four projects (Clean Architecture): Domain (entities and rules such as
   lockout and token state), Application (use cases, DTOs, validators, interfaces), Infrastructure (EF Core,
   repositories, JWT and key management, TOTP, email, Redis) and Api (minimal APIs, middleware, auth). Dependencies
   point inward, so the core logic is testable without HTTP or a real database.
2. **What happens when a user logs in?** Rate limit check, user lookup by normalized email, PBKDF2 verification (or a
   dummy one), lockout bookkeeping, email-verified check, MFA challenge if enabled, otherwise a 15-minute RS256 access
   token plus a 7-day opaque refresh token whose SHA-256 hash is stored, and an audit row.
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
17. **How do tests run without Docker?** SQLite in-memory (shared-cache, kept alive by an open connection), an
    in-memory `IDistributedCache`, `WebApplicationFactory` for the HTTP pipeline, a capturing email sender, and a
    fake handler in place of the Google/GitHub cookie step.
18. **What would break first under load, and how would you scale it?** `/login` CPU (PBKDF2 is slow on purpose),
    then the database. Scale instances horizontally (stateless), use a managed Postgres with read replicas for admin
    queries, Redis for revocation, and move rate limiting to the gateway for global limits.
19. **How do you do observability?** Serilog JSON logs with a correlation id on every line, OpenTelemetry traces and
    metrics (custom counters: logins, lockouts, tokens issued, refresh reuse) exported over OTLP, liveness/readiness
    health checks, and a database audit log for security events.
20. **What did you do to harden the HTTP layer?** HTTPS redirection, HSTS, strict CSP and other security headers,
    CORS allow-list, request body limit, ProblemDetails with no stack traces, forwarded headers trusted only from
    known proxies, `no-store` caching, and a non-root chiseled container image.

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
    shared stores (Postgres/Redis), so instances can be added, removed or restarted freely.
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
- **Rate limits are per instance** (in-memory). See the scaling section.
- **Emails are sent inline** in the request. Failures are logged and don't break the flow, but nothing retries them.
- **Docker image and compose file were not run locally** (no Docker on the build machine); CI builds the image.
- **The Postgres migration is generated but not exercised by the tests**, which use SQLite.

Future improvements:

- Transactional outbox + background worker for emails and audit export; retries with Polly.
- Azure Key Vault (or HSM) for signing keys and Data Protection keys; managed identity for secrets.
- Argon2id password hashing behind the existing `IPasswordHasher` interface; check passwords against the
  HaveIBeenPwned k-anonymity API instead of a small built-in list.
- WebAuthn / passkeys as a second factor or passwordless login.
- Full OIDC provider (authorization endpoint, ID tokens, consent), e.g. by adopting OpenIddict.
- Absolute session lifetime for refresh-token families and a "devices / sessions" API for users.
- Distributed rate limiting (Redis) and per-tenant limits; CAPTCHA after repeated failures.
- Testcontainers-based tests against real PostgreSQL and Redis in CI; load tests (k6).
- Helm chart / Azure Container Apps deployment, blue-green releases.
