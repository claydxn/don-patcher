import os
from pathlib import Path


def _env_bool(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


DATA_DIR = Path(os.environ.get("DON_PATCHER_DATA", "/var/lib/don-patcher"))
DB_PATH = DATA_DIR / "don_patcher.db"
SSH_KEY_PATH = DATA_DIR / "id_ed25519"
SECRET_FILE = DATA_DIR / "secret.key"
INITIAL_PASSWORD_FILE = DATA_DIR / "initial-admin-password"

# Hours between automatic scans of each host (0 disables scheduled scans).
SCAN_INTERVAL_HOURS = float(os.environ.get("DON_PATCHER_SCAN_INTERVAL_HOURS", "6"))
# Maximum number of hosts worked on at the same time.
MAX_PARALLEL = int(os.environ.get("DON_PATCHER_MAX_PARALLEL", "5"))
SSH_CONNECT_TIMEOUT = float(os.environ.get("DON_PATCHER_SSH_TIMEOUT", "15"))
SCAN_TIMEOUT = float(os.environ.get("DON_PATCHER_SCAN_TIMEOUT", "900"))
PATCH_TIMEOUT = float(os.environ.get("DON_PATCHER_PATCH_TIMEOUT", "3600"))
REBOOT_WAIT_TIMEOUT = float(os.environ.get("DON_PATCHER_REBOOT_WAIT", "600"))
# Major release upgrades download and install far more, and Fedora applies them during the reboot.
RELEASE_UPGRADE_TIMEOUT = float(os.environ.get("DON_PATCHER_RELEASE_UPGRADE_TIMEOUT", "10800"))
RELEASE_UPGRADE_REBOOT_WAIT = float(os.environ.get("DON_PATCHER_RELEASE_UPGRADE_REBOOT_WAIT", "2700"))
# Stale threshold for guests whose backup job schedule and retention can't be interpreted.
# Normally each guest's threshold comes from the schedule of the job that backs it up.
BACKUP_MAX_AGE_HOURS = float(os.environ.get("DON_PATCHER_BACKUP_MAX_AGE_HOURS", "36"))
# How often backup/snapshot data is re-read from Proxmox hosts.
BACKUP_REFRESH_MINUTES = float(os.environ.get("DON_PATCHER_BACKUP_REFRESH_MINUTES", "15"))
# Look up installed packages in OSV.dev for known vulnerabilities (needs outbound HTTPS).
CVE_ENABLED = _env_bool("DON_PATCHER_CVE_ENABLED", True)
JOB_RETENTION_DAYS = int(os.environ.get("DON_PATCHER_JOB_RETENTION_DAYS", "90"))

# Set to false only when serving plain HTTP (e.g. local development).
COOKIE_SECURE = _env_bool("DON_PATCHER_COOKIE_SECURE", True)
SESSION_HOURS = int(os.environ.get("DON_PATCHER_SESSION_HOURS", "12"))
