# AuthService improvements, 25 Dec 2026

A focused hardening pass: three real security gaps fixed, each with tests that fail on the old code and pass on
the new code, plus README updates. No big rewrites; the architecture is unchanged.

## Numbers

| | Before | After |
|---|---|---|
| Tests | 239 (153 unit + 86 integration, 7 of them on real SQL Server + MongoDB) | **247** (158 unit + 89 integration, 7 of them on real SQL Server + MongoDB) |
| Result | all passed | all passed, 0 skipped |
| Line coverage | 93.3% | **93.5%** |
| Branch coverage | 80.0% | **80.7%** |
| Method coverage | 95.7% | **95.8%** |
| Build | 0 warnings (warnings are errors) | 0 warnings |

Measured with `dotnet test --collect:"XPlat Code Coverage" --settings coverlet.runsettings` and ReportGenerator,
with SQL Server 2025 and MongoDB running locally (so the real-infrastructure tests ran too).

## What changed and why

### 1. Absolute session lifetime for refresh tokens

- **Problem:** refresh tokens rotate, and each new token lived 7 days from the moment of the refresh. A session that
  was refreshed at least once a week never ended. A stolen refresh token, kept fresh by an attacker, worked forever.
- **Fix:** every refresh token now stores `SessionStartedAtUtc` (the original sign-in), copied to each rotated token.
  A token expires at `min(now + 7 days, sessionStart + 30 days)`. New setting `Jwt:SessionAbsoluteLifetimeDays`
  (default 30, validated 1-365 at startup).
- **Why this design:** the cap is applied when the token is created, so the refresh path needs no extra query or
  check; an old session just has an expired token.
- **Migration:** `RefreshTokenSessionStart` adds the column. I edited the generated migration to backfill existing
  rows with `CreatedAtUtc`; the generated default (year 0001) would have ended every live session at once.
- **Files:** `src/AuthService.Domain/Tokens/RefreshToken.cs`, `src/AuthService.Application/Services/SessionIssuer.cs`,
  `src/AuthService.Application/Services/AuthenticationService.cs`, `src/AuthService.Application/Options/AuthOptions.cs`,
  `src/AuthService.Api/appsettings.json`, `src/AuthService.Infrastructure/Persistence/Migrations/20261224190523_RefreshTokenSessionStart.cs`.
- **Tests:** 3 domain tests (new session starts now; rotated token keeps the start and is capped; the cap doesn't
  shorten early tokens) and 1 service test (refresh every 6 days, and the session still ends on day 30).
  The migration runs on real SQL Server in the real-infrastructure tests.

### 2. Brute-force protection for MFA step-up codes

- **Problem:** wrong TOTP codes at login counted towards the account lockout, but the "step-up" checks (`POST
  /api/v1/mfa/disable` and `POST /api/v1/mfa/recovery-codes`) allowed unlimited guesses. Someone with a stolen
  access token could try all 1,000,000 codes (limited only by the global 600/min per IP) and switch MFA off.
- **Fix:** wrong step-up codes now count towards the same lockout as login. While the account is locked these
  endpoints return `403` with code `mfa.locked`, even for the right code. Failures are audited as
  `mfa.step_up_failed` (plus `account.locked`), and both endpoints now also use the login rate-limit rule.
- **Trade-off:** someone with a stolen access token can lock the real user out for the short, capped cooldown. This
  is the normal lockout trade-off and is far better than unlimited guessing.
- **Files:** `src/AuthService.Application/Services/MfaService.cs`, `src/AuthService.Application/Common/Errors.cs`,
  `src/AuthService.Domain/Auditing/AuditLog.cs`, `src/AuthService.Api/Endpoints/MfaEndpoints.cs`.
- **Tests:** 1 unit test (3 wrong codes lock, the right code is refused while locked, password login is blocked too,
  audit events are written, and it works again after the cooldown) and 1 HTTP integration test (401, 401, then
  `403 mfa.locked`).

### 3. Rate-limit bypass with chunked or padded request bodies

- **Problem:** the per-email rate limit needs the `email` from the JSON body, but the rate limiter runs before model
  binding, so a middleware peeks at the body. It only did that when `Content-Length` was present and at most 16 KB.
  A request sent chunked (no `Content-Length`) or padded past 16 KB with whitespace skipped the per-email limit
  completely.
- **Fix:** the middleware now reads at most 16 KB + 1 byte whether or not the length is known, rewinds the stream
  for the endpoint, and refuses larger bodies on these endpoints with `413` ProblemDetails. (Real request bodies
  here are a few hundred bytes.)
- **Testing detail:** the in-memory TestServer always fills in `Content-Length`, even for chunked content, so the
  first version of the test passed against the old code. The rate-limit test factory now has a small startup
  filter that clears `Content-Length` when a test header is present, like Kestrel does for chunked uploads.
  Both new tests were confirmed to **fail on the old middleware and pass on the new one**.
- **Files:** `src/AuthService.Api/Security/RateLimiting.cs`,
  `tests/AuthService.IntegrationTests/Infrastructure/AuthApiFactory.cs`, `tests/AuthService.IntegrationTests/RateLimitingTests.cs`.

### 4. Documentation

- `README.md`: updated numbers (status, test table, coverage, folder tree). Added the absolute lifetime to the
  feature table, the refresh flow and the config table; new design-decision paragraphs (sliding + absolute
  lifetime, MFA brute-force protection, body peeking for rate limiting); ASVS rows; new interview Q&A 46-48;
  new limitations (no Docker `HEALTHCHECK` in the chiseled image, the step-up lockout trade-off); and a new
  section 16, "How I used AI coding agents (Claude Code) to build this".
- `docs/RESUME_SNIPPET.md`: numbers updated to 247 tests / 93.5%.
- Small fix: a stale comment in the integration test factory said "PostgreSQL"; it now says SQL Server.

## Reviewed and left as they are (deliberately)

- **Password hashing:** PBKDF2-HMAC-SHA512 with 210,000 iterations (OWASP value), automatic re-hash. Fine.
- **Token comparisons:** client secrets and recovery codes use `CryptographicOperations.FixedTimeEquals`; refresh
  and one-time tokens are looked up by SHA-256 hash (indexed equality), so timing reveals nothing useful.
- **Refresh reuse detection, concurrency stamp, `jti`/`sid`/security-stamp revocation:** correct and tested.
- **Global exception handler + ProblemDetails, options validation on start, health checks, cancellation tokens on
  every endpoint and repository call:** already in place.
- **Docker:** multi-stage build, chiseled non-root runtime image. No `HEALTHCHECK` because the image has no shell or
  curl; documented as a limitation (probe `/health/live` and `/health/ready` from the orchestrator).

## Commits (local only, nothing pushed)

1. `Add absolute session lifetime for refresh-token families`
2. `Brute-force protect MFA step-up codes (disable MFA, new recovery codes)`
3. `Close per-email rate-limit bypass via chunked or padded request bodies`
4. `Add HTTP test: guessing the MFA disable code locks the account (403 mfa.locked)`
5. `Docs: README hardening notes, AI-assisted workflow section, improvement log`

## Talking points for the interview

1. "I reviewed my own auth service like an attacker would and found three real gaps. Each fix has a test that fails
   on the old code and passes on the new one."
2. "Refresh-token rotation alone isn't enough: a session refreshed every few days could live forever. I added an
   absolute 30-day lifetime by storing the session start on every token. It needed one column and an EF Core
   migration, and I edited the generated migration to backfill existing rows so live sessions weren't cut off."
3. "MFA was brute-forceable on the step-up endpoints. A 6-digit code is only a million values. Now every TOTP check
   shares the account lockout, and I accepted the trade-off that an attacker can cause a short, capped lockout."
4. "A rate limiter is only as good as its partition key. My per-email limit could be skipped by sending the body
   chunked, because the middleware trusted `Content-Length`. Now it reads a bounded 16 KB and returns 413 beyond that."
5. "When I use an AI coding agent, tests are the contract. The first version of one test passed against the buggy
   code, and checking that showed TestServer always sets `Content-Length`. So I made the test simulate Kestrel."
6. "I keep commits small, with the reason in the message, so the history explains the design. The README records
   every trade-off, including the ones I chose not to fix."
7. "Numbers: 247 automated tests, including 7 against real SQL Server and MongoDB, with 93.5% line coverage and 0
   build warnings with warnings-as-errors."
