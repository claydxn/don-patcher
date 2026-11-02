#!/usr/bin/env bash
# Create a Debian LXC container on this Proxmox VE host and install don-patcher in it.
#
# Run as root on the Proxmox host from inside the copied don-patcher directory:
#   bash deploy/proxmox-create-lxc.sh
#
# Override defaults with environment variables, e.g.:
#   CTID=150 IP=192.168.1.50/24 GW=192.168.1.1 STORAGE=local-zfs bash deploy/proxmox-create-lxc.sh
set -euo pipefail

CTID="${CTID:-$(pvesh get /cluster/nextid)}"
CT_HOSTNAME="${CT_HOSTNAME:-don-patcher}"
STORAGE="${STORAGE:-local-lvm}"              # where the container's disk lives
TEMPLATE_STORAGE="${TEMPLATE_STORAGE:-local}" # where CT templates are stored
BRIDGE="${BRIDGE:-vmbr0}"
IP="${IP:-dhcp}"                             # "dhcp" or CIDR such as 192.168.1.50/24
GW="${GW:-}"                                 # required with a static IP
VLAN="${VLAN:-}"
CORES="${CORES:-2}"
MEMORY="${MEMORY:-1024}"
DISK_GB="${DISK_GB:-8}"
PORT="${DON_PATCHER_PORT:-8443}"

SRC_DIR="$(cd "$(dirname "$0")/.." && pwd)"

command -v pct >/dev/null || { echo "This script must run on a Proxmox VE host." >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || { echo "Run as root." >&2; exit 1; }
[ -f "$SRC_DIR/don_patcher/main.py" ] || { echo "Cannot find don-patcher sources in $SRC_DIR" >&2; exit 1; }
if pct status "$CTID" >/dev/null 2>&1; then
  echo "Container $CTID already exists. Use deploy/proxmox-update-lxc.sh $CTID to upgrade it." >&2
  exit 1
fi

echo "==> Finding latest Debian template"
pveam update >/dev/null
TEMPLATE=""
for release in 13 12; do
  TEMPLATE="$(pveam available --section system | awk '{print $2}' | grep -E "^debian-${release}-standard" | sort -V | tail -n1 || true)"
  [ -n "$TEMPLATE" ] && break
done
[ -n "$TEMPLATE" ] || { echo "No Debian template found via pveam." >&2; exit 1; }
if ! pveam list "$TEMPLATE_STORAGE" | grep -q "$TEMPLATE"; then
  echo "==> Downloading $TEMPLATE"
  pveam download "$TEMPLATE_STORAGE" "$TEMPLATE"
fi

NET="name=eth0,bridge=${BRIDGE},ip=${IP}"
[ -n "$GW" ] && NET="${NET},gw=${GW}"
[ -n "$VLAN" ] && NET="${NET},tag=${VLAN}"

echo "==> Creating container $CTID ($CT_HOSTNAME)"
pct create "$CTID" "${TEMPLATE_STORAGE}:vztmpl/${TEMPLATE}" \
  --hostname "$CT_HOSTNAME" \
  --description "don-patcher - Linux patch management (https://<ip>:${PORT})" \
  --ostype debian \
  --unprivileged 1 \
  --features nesting=1 \
  --cores "$CORES" \
  --memory "$MEMORY" \
  --swap 512 \
  --rootfs "${STORAGE}:${DISK_GB}" \
  --net0 "$NET" \
  --onboot 1 \
  --start 1

echo "==> Waiting for network inside the container"
for _ in $(seq 1 60); do
  if pct exec "$CTID" -- getent hosts deb.debian.org >/dev/null 2>&1; then break; fi
  sleep 2
done

bash "$SRC_DIR/deploy/proxmox-update-lxc.sh" "$CTID"
