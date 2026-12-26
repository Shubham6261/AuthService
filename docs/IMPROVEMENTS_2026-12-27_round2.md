# AuthService improvements, 27 Dec 2026 (round 2)

A scaling and verification pass: Redis-backed rate limiting shared by every instance (with a safe fallback), the
real-infrastructure tests running in CI through Testcontainers, k6 load tests with measured results, architecture
diagrams in the README and a Helm chart. Every code change has tests; the architecture is unchanged.

## Numbers

| | Before (27 Dec, `acb7746`) | After (27 Dec (round 2)) |
|---|---|---|
| Tests | 279 (179 unit + 100 integration, 8 on real SQL Server + MongoDB) | **290** (179 unit + 111 integration, 11 on real SQL Server + MongoDB + Redis) |
| Real-infrastructure tests in CI | 8 skipped (no databases on the runner) | **11 run, 0 skipped** (Testcontainers) |
| Line / branch / method coverage | 94.0% / 81.8% / 96.0% | **94.6% / 82.2% / 96.1%** |
| CI `build-test` job | 58 s | 76 s (+18 s for 11 end-to-end tests that now really run) |
| Build | 0 warnings (warnings are errors) | 0 warnings |
| Load tests | none | k6: about 9,000 req/s token-checked reads (p95 14.6 ms); about 60 sign-ins/s per instance (p95 120 ms) |

Coverage: `dotnet test --collect:"XPlat Code Coverage" --settings coverlet.runsettings` + ReportGenerator, with SQL
Server 2025, MongoDB and Redis 7 running locally (so the real-infrastructure tests ran too).

## What changed and why

### 1. Redis-backed distributed rate limiting (config switch, in-memory stays the default)

- **Problem:** the rate limits were per instance. With N instances an attacker gets about N times the per-email
  login limit. This was listed as a known limitation and left for later in the 27 Dec pass.
- **Fix:** `RateLimiting:Store` = `Memory` (default) or `Redis`. `DistributedRateLimiter` (a
  `PartitionedRateLimiter<HttpContext>` used as the global limiter) works out the same windows as the in-memory
  limiter (global per IP, rule per IP, rule per email; shared code `RateLimitingSetup.WindowsFor`) and counts each
  in Redis with a Lua script: `INCR`, and on the first hit `PEXPIRE`, returning the count and `PTTL`. The windows of
  one request are sent concurrently (pipelined on the shared multiplexer). Over any limit means 429 with
  `Retry-After` = the longest time left.
- **Fallback:** a Redis error or no answer within `RedisTimeoutMilliseconds` (250) checks the request against the
  same limits in memory, logs a warning, increments `auth.ratelimit.redis_fallbacks`, and skips Redis for
  `RedisRetryAfterFailureSeconds` (15) so an outage does not add a timeout to every request.
- **Why this design:** the Lua script makes increment + expiry atomic across instances (no lost hits, no counter
  without a TTL). One key per script call keeps it Redis Cluster safe. The synchronous `AttemptAcquire` never
  counts (network I/O there would block a thread), so the rate-limiting middleware always uses the async path and a
  hit is counted once. Falling back to in-memory limits is fail-safe: never "no limit".
  `Store=Redis` without `ConnectionStrings:Redis` stops the app at startup. Docker Compose and the Helm chart use
  `Store=Redis`.
- **Trade-off:** fixed windows allow a burst of up to 2x the limit across a window boundary; a sliding log would be
  exact but needs a sorted set per key.
- **Files:** `src/AuthService.Api/Security/DistributedRateLimiting.cs` (new: `IRateLimitCounterStore`,
  `RedisRateLimitCounterStore`, `DistributedRateLimiter`), `Security/RateLimiting.cs` (windows shared by both
  stores), `Configuration/ApiOptions.cs` (`RateLimitStore`, four new options), `ApiServiceCollectionExtensions.cs`,
  `appsettings.json`, `docker-compose.yml`.
- **Tests (11 new):** `DistributedRateLimiterTests` (8, fake store, no Redis needed): global/IP/email keys and
  windows, reject over the limit with `Retry-After` from the TTL; another email from the same IP still allowed;
  endpoints without a rule use only the global window; the sync path never counts; Redis error falls back to memory
  (still limited) and Redis is not tried again until the retry time; a slow Redis times out into the fallback;
  `Store=Redis` without a connection string fails at startup; with Redis unreachable the API still answers and
  limits in memory. `RedisRateLimitingTests` (3, real Redis): **two API instances share one per-email limit**; every
  counter key in Redis has a TTL; 50 concurrent increments give exactly 1..50 and later hits do not restart the
  window.

### 2. Testcontainers: real-infrastructure tests in CI

- **Problem:** the SQL Server + MongoDB tests skipped themselves on GitHub Actions, so the most realistic tests
  never ran in CI.
- **Fix:** `RealInfrastructure` has two modes. `AUTHSERVICE_IT_CONTAINERS=true` starts SQL Server 2025, MongoDB 8 and
  Redis 7 with Testcontainers 4.17.0 (once per test run, in parallel, on first use; random SA password per run;
  removed at exit and by Ryuk). Otherwise it uses the servers already running locally (the fast path) and skips
  when they are not reachable. Redis was added to the real stack: the real-infrastructure API now uses Redis for the
  cache, the denylist and the rate limiter (`Store=Redis`, unique key prefix per fixture).
- **CI:** the test step sets `AUTHSERVICE_IT_CONTAINERS=true`; a step before restore pulls the three images in the
  background so the downloads overlap restore and build. In containers mode nothing is skipped: a Docker problem
  fails the run instead of hiding the tests.
- **Files:** `tests/AuthService.IntegrationTests/RealInfrastructure/RealInfrastructure.cs`,
  `RealInfrastructureApiFactory.cs`, `RealInfrastructureTests.cs` (readiness now includes Redis),
  `AuthService.IntegrationTests.csproj`, `Directory.Packages.props`, `.github/workflows/ci.yml`.
- **Verified:** locally in both modes (local servers: 11 passed in 7 s; containers: 11 passed in 17 s, containers
  removed afterwards); on GitHub Actions run 52016456369: 179 unit + 111 integration passed, 0 skipped.

### 3. k6 load tests (`loadtests/`)

- **Scripts:** `smoke.js` (1 user, every main endpoint), `read-heavy.js` (ramp to 50 users: `/users/me` with a Bearer
  token + JWKS), `login-refresh.js` (constant arrival rate of sign-ins: login, `/users/me`, refresh),
  `rate-limit.js` (15 wrong-password logins for one email: 10 x 401 then 429). Thresholds on p95 latency, error rate
  and dropped iterations.
- **Runner:** `loadtests/run-local.sh` builds Release, starts the API on port 5090 against local SQL Server, MongoDB
  and Redis in separate load-test databases, seeds a load-test admin, runs the scripts, stops the API. Results go to
  `loadtests/results/` (git-ignored).
- **Measured** (k6 v2.4.0, Apple M5 laptop with 10 cores, API + databases + k6 on the same machine, one instance):

| Run | Result |
|---|---|
| read-heavy, rate limiting off | 8,997 req/s; `/users/me` p95 14.6 ms; JWKS p95 0.81 ms; 0 errors |
| read-heavy, in-memory limiter | 8,265 req/s; `/users/me` p95 16.1 ms; JWKS p95 0.85 ms |
| read-heavy, Redis limiter | 7,400 req/s; `/users/me` p95 15.3 ms; JWKS p95 3.4 ms (mean 1.74 vs 0.36 ms) |
| login-refresh, 20/s | login p95 77.9 ms (mean 71.8), refresh p95 6.3 ms, 0 errors |
| login-refresh, 60/s | 59.8 it/s, 3 dropped; login p95 119.8 ms, refresh p95 18.3 ms, 0 errors |
| login-refresh, 100/s | saturated: 76.5 it/s, 1,011 dropped, login p95 2.87 s (thresholds failed), 0 errors |
| rate-limit, Redis store | 401 x10 then 429 x5 with `Retry-After`; counter keys seen in Redis |

- **Reading:** one instance here handles about 60 sign-ins/s (PBKDF2 210k iterations, about 70 ms of one core each,
  by design) and saturates between 60 and 100/s by queueing, not by failing. The Redis limiter costs one pipelined
  round trip per request (+1.4 ms mean on the sub-millisecond JWKS call). These are local numbers, not production
  capacity figures; k6 competed with the API for CPU.

### 4. Architecture diagrams (README)

- Component diagram updated: OutboxWorker, SMTP, Redis rate-limit counters, outbox rows in the same transaction.
- New "Token lifecycle at a glance" sequence: login, a downstream API validating the JWT with JWKS, refresh
  rotation, an authenticated call with the revocation lookups.
- New 8.6: outbox sequence (atomic claim with a lease, Polly, backoff) and a state diagram (Pending, Leased,
  Processed, Failed, purge).
- New 8.7: rate-limiting flowchart (store switch, Lua counter, timeout and fallback, 429).

### 5. Helm chart (`deploy/helm/authservice`)

- Deployment (2+ replicas, `maxUnavailable: 0`, startup/liveness on `/health/live`, readiness on `/health/ready`,
  topology spread), Service, ConfigMap (checksum annotation rolls pods on change), optional Ingress, HPA on CPU,
  PodDisruptionBudget, ServiceAccount without a token.
- Pod security: non-root UID 1654 (checked: the `app` user in the chiseled image's `/etc/passwd`; Kubernetes cannot
  verify a non-numeric `USER app`), read-only root file system with an `emptyDir` for `/tmp`, no privilege
  escalation, all capabilities dropped, `RuntimeDefault` seccomp.
- Secrets only from an existing Secret (`existingSecret`, loaded with `envFrom`); none in values.
- Lints clean locally with Helm 4.3.3 (`helm lint --strict`), and CI now lints and renders it. Not installed on any
  cluster.

## Not done / left for later

- k6 in CI (needs the full stack started in the workflow); a migration Job in the Helm chart; installing the chart on
  a real cluster.
- `docs/RESUME_SNIPPET.md` was not changed in this pass.

## Commits

1. `c3c6d3d` Redis-backed distributed rate limiting with in-memory fallback; Testcontainers for real-infra tests
2. `484bdd2` CI: run the real-infrastructure tests on Testcontainers; pre-pull images in the background
3. `d39ec8f` Add k6 load tests (smoke, read-heavy, login-refresh, rate-limit) and a local runner
4. `c072009` Add Helm chart (deploy/helm/authservice): HPA, PDB, probes, non-root read-only pod
5. CI: lint and render the Helm chart; README: diagrams, k6 results, Helm, Testcontainers; docs for this pass

## Talking points for the interview

1. "In-memory rate limits multiply by the number of instances. I moved the counters to Redis with a Lua script per
   window, INCR plus PEXPIRE on the first hit, atomic and cluster safe, and proved it with a test that runs two API
   instances against one Redis."
2. "If Redis is down or slow, the limiter falls back to the same limits in memory and stops trying Redis for 15
   seconds. Never fail open, never add a timeout to every request."
3. "The real-database tests used to skip in CI. With Testcontainers they now start SQL Server, MongoDB and Redis on
   the runner; it costs 18 seconds and 11 end-to-end tests run on every push."
4. "k6 showed the shape of the service: reads are cheap, about 9,000 per second at a p95 of 15 ms on my laptop, and
   login is CPU-bound at about 60 per second per instance because of PBKDF2. So the Helm chart autoscales on CPU."
