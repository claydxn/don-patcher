import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    pw_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hosts (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    address TEXT NOT NULL,
    port INTEGER NOT NULL DEFAULT 22,
    username TEXT NOT NULL DEFAULT 'root',
    group_name TEXT NOT NULL DEFAULT '',
    host_key TEXT,
    os_family TEXT,
    os_id TEXT,
    os_name TEXT,
    os_version TEXT,
    kernel TEXT,
    arch TEXT,
    uptime_seconds INTEGER,
    reboot_required TEXT,
    pending_count INTEGER NOT NULL DEFAULT 0,
    security_count INTEGER NOT NULL DEFAULT 0,
    last_attempt TEXT,
    last_scan TEXT,
    last_status TEXT,
    last_error TEXT,
    last_warning TEXT,
    virt TEXT,
    release_product TEXT,
    release_version TEXT,
    created TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS updates (
    id INTEGER PRIMARY KEY,
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    kind TEXT NOT NULL DEFAULT 'package',
    package TEXT NOT NULL,
    arch TEXT,
    current_version TEXT,
    new_version TEXT,
    repo TEXT,
    security INTEGER NOT NULL DEFAULT 0,
    advisory TEXT
);
CREATE INDEX IF NOT EXISTS updates_host ON updates(host_id);

CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY,
    host_id INTEGER REFERENCES hosts(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    mode TEXT,
    packages TEXT,
    reboot TEXT NOT NULL DEFAULT 'never',
    status TEXT NOT NULL,
    created_by TEXT,
    created TEXT NOT NULL DEFAULT (datetime('now')),
    started TEXT,
    finished TEXT,
    output TEXT NOT NULL DEFAULT '',
    params TEXT
);
CREATE INDEX IF NOT EXISTS jobs_host ON jobs(host_id, id);

CREATE TABLE IF NOT EXISTS pve_inventory (
    host_id INTEGER PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
    collected TEXT,
    data TEXT,
    error TEXT
);

CREATE TABLE IF NOT EXISTS host_inventory (
    host_id INTEGER PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
    ecosystem TEXT,
    packages TEXT NOT NULL DEFAULT '[]',
    collected TEXT,
    assessed TEXT,
    coverage TEXT,
    note TEXT
);

CREATE TABLE IF NOT EXISTS vulns (
    id TEXT PRIMARY KEY,
    modified TEXT,
    data TEXT NOT NULL,
    fetched TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS host_vulns (
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    vuln_id TEXT NOT NULL,
    package TEXT NOT NULL,
    installed_version TEXT,
    fixed_version TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    resolved TEXT,
    PRIMARY KEY (host_id, vuln_id, package)
);
CREATE INDEX IF NOT EXISTS host_vulns_vuln ON host_vulns(vuln_id);

CREATE TABLE IF NOT EXISTS schedules (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    days TEXT NOT NULL,
    time TEXT NOT NULL,
    timezone TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_value TEXT NOT NULL DEFAULT '',
    mode TEXT NOT NULL,
    reboot TEXT NOT NULL,
    snapshot INTEGER NOT NULL DEFAULT 0,
    keep_snapshots INTEGER NOT NULL DEFAULT 2,
    next_run TEXT,
    last_run TEXT,
    last_result TEXT,
    created TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

# Columns added after the first release; created on existing databases at startup.
ADDED_COLUMNS = {
    "hosts": {
        "last_warning": "TEXT",
        "virt": "TEXT",
        "release_product": "TEXT",
        "release_version": "TEXT",
    },
    "jobs": {
        "params": "TEXT",
    },
}

_lock = threading.RLock()
_conn: sqlite3.Connection | None = None


def now() -> str:
    """UTC timestamp in the same format as SQLite's datetime('now')."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def init() -> None:
    global _conn
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    _conn = sqlite3.connect(config.DB_PATH, check_same_thread=False, isolation_level=None)
    _conn.row_factory = sqlite3.Row
    _conn.execute("PRAGMA journal_mode=WAL")
    _conn.execute("PRAGMA foreign_keys=ON")
    _conn.executescript(SCHEMA)
    for table, columns in ADDED_COLUMNS.items():
        existing = {row["name"] for row in _conn.execute(f"PRAGMA table_info({table})")}
        for name, sql_type in columns.items():
            if name not in existing:
                _conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {sql_type}")


def query(sql: str, params=()) -> list[dict]:
    with _lock:
        return [dict(r) for r in _conn.execute(sql, params).fetchall()]


def one(sql: str, params=()) -> dict | None:
    rows = query(sql, params)
    return rows[0] if rows else None


def execute(sql: str, params=()) -> int:
    """Run a statement and return the last inserted row id."""
    with _lock:
        return _conn.execute(sql, params).lastrowid


def get_setting(key: str, default=None):
    row = one("SELECT value FROM settings WHERE key = ?", (key,))
    return json.loads(row["value"]) if row else default


def set_setting(key: str, value) -> None:
    execute("INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, json.dumps(value)))


@contextmanager
def transaction():
    with _lock:
        _conn.execute("BEGIN")
        try:
            yield _conn
            _conn.execute("COMMIT")
        except BaseException:
            _conn.execute("ROLLBACK")
            raise
