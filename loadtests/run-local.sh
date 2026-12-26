#!/usr/bin/env bash
# Start the API (Release build) on http://localhost:5090 against the local SQL Server, MongoDB and Redis, in their own
# load-test databases, then run one or more k6 scripts and stop the API.
#
#   loadtests/run-local.sh                      # smoke + read-heavy + login-refresh
#   loadtests/run-local.sh read-heavy.js        # just one script
#   RATE=40 loadtests/run-local.sh login-refresh.js
#
# Needs: k6 on PATH (or K6=/path/to/k6), SQL Server on localhost,1433 with the password in the API user-secrets
# (Database:Password) or Database__Password, MongoDB on localhost:27017, Redis on localhost:6379.
# Rate limiting is off by default for the throughput runs (it would turn the load into 429s). RATE_LIMITING=true turns
# it on (RATE_LIMIT_STORE=Redis|Memory, default Redis); run rate-limit.js that way. Any other setting can be passed as
# an environment variable, e.g. RateLimiting__GlobalPerIpPerMinute=1000000. Databases used: AuthService_LoadTest (SQL Server) and authservice_loadtest (MongoDB).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
K6="${K6:-k6}"
PORT="${PORT:-5090}"
export BASE_URL="http://localhost:$PORT"
# A local-only seed account for the throw-away load-test database (not a real secret); override if you like.
export AUTH_EMAIL="${AUTH_EMAIL:-loadtest-admin@example.com}"
export AUTH_PASSWORD="${AUTH_PASSWORD:-LoadTest-Local-Only-Pass-1!}"
RATE_LIMITING="${RATE_LIMITING:-false}"
SCRIPTS=("$@")
[[ ${#SCRIPTS[@]} -eq 0 ]] && SCRIPTS=(smoke.js read-heavy.js login-refresh.js)

if [[ -x "$HOME/.dotnet/dotnet" ]]; then export DOTNET_ROOT="$HOME/.dotnet" PATH="$HOME/.dotnet:$PATH"; fi
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1

dotnet build "$ROOT/src/AuthService.Api" -c Release -v quiet -nologo >/dev/null

(
  cd "$ROOT/src/AuthService.Api"
  ASPNETCORE_ENVIRONMENT=Development \
  ASPNETCORE_URLS="$BASE_URL" \
  ConnectionStrings__Database="Server=localhost,1433;Database=AuthService_LoadTest;User Id=sa;TrustServerCertificate=True;Encrypt=True" \
  ConnectionStrings__Redis="localhost:6379,abortConnect=false" \
  Mongo__Database=authservice_loadtest \
  Jwt__Issuer="$BASE_URL" \
  Seed__AdminEmail="$AUTH_EMAIL" \
  Seed__AdminPassword="$AUTH_PASSWORD" \
  RateLimiting__Enabled="$RATE_LIMITING" \
  RateLimiting__Store="${RATE_LIMIT_STORE:-Redis}" \
  Serilog__MinimumLevel__Default=Warning \
  exec dotnet run -c Release --no-build --no-launch-profile
) > "$ROOT/loadtests/results/api.log" 2>&1 &
API_PID=$!
trap 'pkill -P $API_PID 2>/dev/null || true; kill $API_PID 2>/dev/null || true' EXIT

for _ in $(seq 1 60); do
  curl -fsS "$BASE_URL/health/ready" >/dev/null 2>&1 && break
  sleep 1
done
curl -fsS "$BASE_URL/health/ready" >/dev/null || { echo "API did not become ready; see loadtests/results/api.log"; exit 1; }

for script in "${SCRIPTS[@]}"; do
  name="${script%.js}"
  echo "== $script"
  "$K6" run --quiet --summary-export "$ROOT/loadtests/results/$name.json" "$ROOT/loadtests/$script" | tee "$ROOT/loadtests/results/$name.txt"
done
