#!/usr/bin/env bash
# Deploy AuthService to an Ubuntu VM.
#   ./deploy.sh docker    -> build the image and (re)start the docker compose stack on the VM
#   ./deploy.sh systemd   -> publish the app, copy it to /opt/authservice/releases/<timestamp>, switch the
#                            "current" symlink and restart the systemd service (keeps the last 5 releases)
# Run it ON the VM from the repository root (git pull first). Needs sudo for the systemd mode.
set -euo pipefail

MODE="${1:-docker}"
APP_DIR=/opt/authservice
HEALTH_URL="http://127.0.0.1:8080/health/ready"

wait_healthy() {
  echo "Waiting for $HEALTH_URL ..."
  for _ in $(seq 1 30); do
    if curl -fsS "$HEALTH_URL" >/dev/null 2>&1; then
      echo "Service is healthy."
      return 0
    fi
    sleep 2
  done
  echo "Service did not become healthy in time." >&2
  return 1
}

case "$MODE" in
  docker)
    [[ -f .env ]] || { echo "Missing .env (copy .env.example and fill it in)." >&2; exit 1; }
    docker compose build api
    docker compose up -d
    wait_healthy
    ;;

  systemd)
    command -v dotnet >/dev/null || { echo "Install the .NET 10 runtime first (see deploy/README-deploy.md)." >&2; exit 1; }
    RELEASE="$APP_DIR/releases/$(date +%Y%m%d%H%M%S)"
    dotnet publish src/AuthService.Api/AuthService.Api.csproj -c Release -o ./publish /p:UseAppHost=false
    sudo mkdir -p "$RELEASE"
    sudo cp -r ./publish/. "$RELEASE/"
    sudo chown -R authservice:authservice "$APP_DIR"
    sudo ln -sfn "$RELEASE" "$APP_DIR/current"
    sudo systemctl restart authservice
    if ! wait_healthy; then
      PREVIOUS=$(ls -1dt "$APP_DIR"/releases/* | sed -n 2p)
      if [[ -n "$PREVIOUS" ]]; then
        echo "Rolling back to $PREVIOUS"
        sudo ln -sfn "$PREVIOUS" "$APP_DIR/current"
        sudo systemctl restart authservice
      fi
      exit 1
    fi
    ls -1dt "$APP_DIR"/releases/* | tail -n +6 | xargs -r sudo rm -rf
    ;;

  *)
    echo "Usage: $0 [docker|systemd]" >&2
    exit 2
    ;;
esac
