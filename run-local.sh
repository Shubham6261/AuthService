#!/usr/bin/env bash
# Run AuthService locally against SQL Server (localhost,1433) and MongoDB (localhost:27017).
#
#   ./run-local.sh            start in the background (same as "start")
#   ./run-local.sh start      build, apply migrations (on startup) and start on http://localhost:5080
#   ./run-local.sh stop       stop the background instance
#   ./run-local.sh restart    stop + start
#   ./run-local.sh status     is it running? (plus /health/ready)
#   ./run-local.sh logs       follow the log file
#   ./run-local.sh fg         run in the foreground (Ctrl+C to stop)
#
# The SQL Server password is NOT in this repo. Provide it once with user-secrets (recommended):
#   dotnet user-secrets set "Database:Password" "<password>" --project src/AuthService.Api
# or export Database__Password=<password>, or put it in the git-ignored src/AuthService.Api/appsettings.Local.json.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
API_DIR="$ROOT/src/AuthService.Api"
RUN_DIR="$ROOT/.run"
LOG_DIR="$ROOT/logs"
PID_FILE="$RUN_DIR/authservice.pid"
LOG_FILE="$LOG_DIR/authservice.log"
URL="${AUTHSERVICE_URL:-http://localhost:5080}"

# .NET 10 SDK installed per-user in ~/.dotnet (falls back to whatever "dotnet" is on PATH).
if [[ -x "$HOME/.dotnet/dotnet" ]]; then
  export DOTNET_ROOT="$HOME/.dotnet"
  export PATH="$DOTNET_ROOT:$PATH"
fi
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
export ASPNETCORE_ENVIRONMENT="${ASPNETCORE_ENVIRONMENT:-Development}"
export ASPNETCORE_URLS="$URL"

mkdir -p "$RUN_DIR" "$LOG_DIR"

is_running() {
  [[ -f "$PID_FILE" ]] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null
}

check_port() { # host port name
  if ! (exec 3<>"/dev/tcp/$1/$2") 2>/dev/null; then
    echo "WARNING: $3 is not reachable on $1:$2 (start its Docker container first)." >&2
  fi
}

build() {
  echo "Building..."
  dotnet build "$API_DIR" -c Debug -nodeReuse:false -v quiet -nologo
}

start() {
  if is_running; then
    echo "Already running (pid $(cat "$PID_FILE")) on $URL"
    return 0
  fi
  check_port localhost 1433 "SQL Server"
  check_port localhost 27017 "MongoDB"
  build
  echo "Starting AuthService on $URL (env $ASPNETCORE_ENVIRONMENT). Migrations are applied on startup."
  cd "$API_DIR"
  nohup dotnet run --no-build --no-launch-profile >>"$LOG_FILE" 2>&1 &
  echo $! >"$PID_FILE"
  cd "$ROOT"

  for _ in $(seq 1 60); do
    if curl -fsS "$URL/health/live" >/dev/null 2>&1; then
      echo "Up: $URL  (pid $(cat "$PID_FILE"), log $LOG_FILE)"
      echo "  API reference : $URL/scalar/"
      echo "  Health        : $URL/health"
      echo "  OIDC discovery: $URL/.well-known/openid-configuration"
      return 0
    fi
    if ! is_running; then
      echo "AuthService exited during startup. Last log lines:" >&2
      tail -n 30 "$LOG_FILE" >&2
      rm -f "$PID_FILE"
      return 1
    fi
    sleep 1
  done
  echo "Still not answering after 60 s; see $LOG_FILE" >&2
  return 1
}

stop() {
  if ! is_running; then
    echo "Not running."
    rm -f "$PID_FILE"
    return 0
  fi
  local pid
  pid="$(cat "$PID_FILE")"
  # "dotnet run" starts the app as a child process: stop the children too.
  pkill -TERM -P "$pid" 2>/dev/null || true
  kill -TERM "$pid" 2>/dev/null || true
  for _ in $(seq 1 20); do
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.5
  done
  kill -KILL "$pid" 2>/dev/null || true
  rm -f "$PID_FILE"
  echo "Stopped."
}

status() {
  if is_running; then
    echo "Running (pid $(cat "$PID_FILE")) on $URL"
    curl -sS "$URL/health/ready" && echo
  else
    echo "Not running."
  fi
}

case "${1:-start}" in
  start) start ;;
  stop) stop ;;
  restart) stop; start ;;
  status) status ;;
  logs) tail -f "$LOG_FILE" ;;
  fg) check_port localhost 1433 "SQL Server"; check_port localhost 27017 "MongoDB"; cd "$API_DIR"; exec dotnet run --no-launch-profile ;;
  *) echo "Usage: $0 {start|stop|restart|status|logs|fg}" >&2; exit 2 ;;
esac
