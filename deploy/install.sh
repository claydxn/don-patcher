#!/usr/bin/env bash
# Install or upgrade don-patcher on a Debian/Ubuntu system (e.g. inside the LXC container).
# Run as root from the unpacked source tree:  bash deploy/install.sh
set -euo pipefail

SRC_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_DIR=/opt/don-patcher
DATA_DIR=/var/lib/don-patcher
ENV_FILE=/etc/don-patcher.env
PORT="${DON_PATCHER_PORT:-8443}"

[ "$(id -u)" -eq 0 ] || { echo "Run as root." >&2; exit 1; }

echo "==> Installing system packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q python3 python3-venv openssl ca-certificates >/dev/null

echo "==> Creating service user and directories"
id don-patcher >/dev/null 2>&1 || useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin don-patcher
install -d -o don-patcher -g don-patcher -m 700 "$DATA_DIR"
install -d -m 755 "$APP_DIR"

echo "==> Installing application"
rm -rf "$APP_DIR/don_patcher"
cp -r "$SRC_DIR/don_patcher" "$SRC_DIR/requirements.txt" "$APP_DIR/"
[ -d "$APP_DIR/venv" ] || python3 -m venv "$APP_DIR/venv"
"$APP_DIR/venv/bin/pip" install -q --upgrade pip
"$APP_DIR/venv/bin/pip" install -q -r "$APP_DIR/requirements.txt"

if [ ! -f "$DATA_DIR/tls.crt" ]; then
  echo "==> Generating self-signed TLS certificate"
  IPADDR="$(hostname -I 2>/dev/null | awk '{print $1}')"
  SAN="DNS:$(hostname),DNS:localhost"
  [ -n "$IPADDR" ] && SAN="${SAN},IP:${IPADDR}"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
    -subj "/CN=$(hostname)" -addext "subjectAltName=${SAN}" \
    -keyout "$DATA_DIR/tls.key" -out "$DATA_DIR/tls.crt" 2>/dev/null
  chown don-patcher:don-patcher "$DATA_DIR/tls.key" "$DATA_DIR/tls.crt"
  chmod 600 "$DATA_DIR/tls.key"
fi

if [ ! -f "$ENV_FILE" ]; then
  cat > "$ENV_FILE" <<EOF
# don-patcher settings - restart with: systemctl restart don-patcher
DON_PATCHER_DATA=$DATA_DIR
DON_PATCHER_PORT=$PORT
# Hours between automatic scans (0 disables)
DON_PATCHER_SCAN_INTERVAL_HOURS=6
# Hosts processed in parallel
DON_PATCHER_MAX_PARALLEL=5
EOF
  chmod 644 "$ENV_FILE"
fi

# All state (users, hosts, keys, history) lives in $DATA_DIR and is never removed by this script.
# Snapshot the database before the new version starts and migrates it; keep the last 10.
if [ -f "$DATA_DIR/don_patcher.db" ]; then
  echo "==> Backing up database"
  BACKUP_DIR="$DATA_DIR/backups"
  install -d -o don-patcher -g don-patcher -m 700 "$BACKUP_DIR"
  BACKUP="$BACKUP_DIR/don_patcher-$(date +%Y%m%d-%H%M%S).db"
  # Run as the service user so SQLite never leaves root-owned WAL files behind.
  runuser -u don-patcher -- "$APP_DIR/venv/bin/python" -c \
    'import sqlite3, sys; src = sqlite3.connect(sys.argv[1]); dst = sqlite3.connect(sys.argv[2]); src.backup(dst); dst.close(); src.close()' \
    "$DATA_DIR/don_patcher.db" "$BACKUP"
  echo "    $BACKUP"
  ls -1t "$BACKUP_DIR"/don_patcher-*.db | tail -n +11 | xargs -r rm -f
fi

cp "$SRC_DIR/deploy/don-patcher.service" /etc/systemd/system/don-patcher.service
systemctl daemon-reload
systemctl enable don-patcher >/dev/null 2>&1
systemctl restart don-patcher

echo "==> Waiting for don-patcher to start"
for _ in $(seq 1 30); do
  systemctl is-active --quiet don-patcher && [ -f "$DATA_DIR/id_ed25519.pub" ] && break
  sleep 1
done
systemctl is-active --quiet don-patcher || { journalctl -u don-patcher -n 30 --no-pager; exit 1; }

PORT_NOW="$(. "$ENV_FILE"; echo "${DON_PATCHER_PORT:-8443}")"
IPADDR="$(hostname -I 2>/dev/null | awk '{print $1}')"
echo
echo "don-patcher is running:  https://${IPADDR:-<container-ip>}:${PORT_NOW}"
if [ -f "$DATA_DIR/initial-admin-password" ]; then
  echo "Login:                  admin / $(cat "$DATA_DIR/initial-admin-password")"
  echo "                        (change it under Settings after logging in)"
fi
echo "SSH public key to authorise on managed hosts:"
echo "  $(cat "$DATA_DIR/id_ed25519.pub")"
