# Deploying to the Azure Ubuntu VM

These steps assume Ubuntu 24.04, a DNS A record `auth.shubhamserver.in` -> VM public IP, and that the Azure
Network Security Group allows inbound TCP 80 and 443 (and 22 for SSH). Nothing here creates Azure resources.

## 1. Base packages

```bash
sudo apt update && sudo apt -y upgrade
sudo apt -y install nginx certbot python3-certbot-nginx git curl ufw
sudo ufw allow OpenSSH && sudo ufw allow 'Nginx Full' && sudo ufw enable
```

## 2a. Option A: Docker (recommended)

```bash
# Docker Engine + compose plugin: https://docs.docker.com/engine/install/ubuntu/
git clone https://github.com/Shubham6261/AuthService.git ~/AuthService && cd ~/AuthService
cp .env.example .env && nano .env        # strong MSSQL_SA_PASSWORD, JWT_ISSUER=https://auth.shubhamserver.in, admin seed
./deploy/deploy.sh docker
```

In `docker-compose.yml`, change the api port mapping to `"127.0.0.1:8080:8080"` on the VM so the API is only
reachable through nginx, and remove the MailHog service in favour of a real SMTP provider.

## 2b. Option B: systemd (no Docker)

```bash
sudo apt -y install redis-server
# .NET 10 runtime: https://learn.microsoft.com/dotnet/core/install/linux-ubuntu (or the dotnet-install script)
# SQL Server 2025 (Linux package or the mcr.microsoft.com/mssql/server:2025-latest container) bound to 127.0.0.1:1433,
# and MongoDB 8 bound to 127.0.0.1:27017. Create a SQL login for the service (needs dbcreator for the first migration,
# or create the AuthService database yourself and make the login db_owner of it):
#   CREATE LOGIN authservice WITH PASSWORD = 'CHANGE_ME'; ALTER SERVER ROLE dbcreator ADD MEMBER authservice;
sudo useradd --system --home /opt/authservice --shell /usr/sbin/nologin authservice
sudo mkdir -p /etc/authservice /opt/authservice/releases
sudo cp deploy/authservice.env.example /etc/authservice/authservice.env
sudo chmod 600 /etc/authservice/authservice.env && sudo nano /etc/authservice/authservice.env
sudo cp deploy/authservice.service /etc/systemd/system/ && sudo systemctl daemon-reload && sudo systemctl enable authservice
./deploy/deploy.sh systemd
```

## 3. nginx + TLS (Let's Encrypt)

```bash
sudo mkdir -p /var/www/certbot
# First get the certificate with a temporary HTTP-only server block:
sudo certbot certonly --nginx -d auth.shubhamserver.in --agree-tos -m you@example.com --no-eff-email
sudo cp deploy/nginx-auth.shubhamserver.in.conf /etc/nginx/sites-available/auth.shubhamserver.in
sudo ln -sf /etc/nginx/sites-available/auth.shubhamserver.in /etc/nginx/sites-enabled/
sudo rm -f /etc/nginx/sites-enabled/default
sudo nginx -t && sudo systemctl reload nginx
sudo certbot renew --dry-run              # renewal runs automatically from the certbot systemd timer
```

## 4. Smoke test

```bash
curl https://auth.shubhamserver.in/.well-known/openid-configuration
curl https://auth.shubhamserver.in/.well-known/jwks.json
curl -s http://127.0.0.1:8080/health/ready   # on the VM
```

## 5. Operations

- Logs: `docker compose logs -f api` or `journalctl -u authservice -f` (JSON lines).
- Rotate the signing key: `POST /api/v1/admin/keys/rotate` with an admin token (old keys stay in JWKS for 24 h).
- Backups: `pg_dump authservice` daily; the database also holds the Data Protection key ring and signing keys,
  so protect backups like secrets.
