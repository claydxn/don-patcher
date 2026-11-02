#!/usr/bin/env bash
# Copy the current don-patcher sources into an existing container and (re)install.
# Safe to run repeatedly: data in /var/lib/don-patcher is preserved.
#
#   bash deploy/proxmox-update-lxc.sh <CTID>
set -euo pipefail

CTID="${1:?usage: $0 <CTID>}"
SRC_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TARBALL="$(mktemp /tmp/don-patcher-src.XXXXXX.tgz)"
trap 'rm -f "$TARBALL"' EXIT

echo "==> Packaging sources"
tar -C "$SRC_DIR" --exclude='__pycache__' --exclude='.git' --exclude='.venv' --exclude='data' -czf "$TARBALL" .

echo "==> Copying into container $CTID"
pct exec "$CTID" -- rm -rf /root/don-patcher-src
pct exec "$CTID" -- mkdir -p /root/don-patcher-src
pct push "$CTID" "$TARBALL" /root/don-patcher-src.tgz
pct exec "$CTID" -- tar -xzf /root/don-patcher-src.tgz -C /root/don-patcher-src
pct exec "$CTID" -- rm -f /root/don-patcher-src.tgz

echo "==> Running installer"
pct exec "$CTID" -- env DON_PATCHER_PORT="${DON_PATCHER_PORT:-8443}" bash /root/don-patcher-src/deploy/install.sh
