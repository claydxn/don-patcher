"""Recurring package patching (never release upgrades).

A schedule picks hosts, weekdays and a local time. When it fires, each target
host gets a patch job that scans first, skips hosts with nothing to install,
optionally snapshots the Proxmox guest, then patches.
"""

import asyncio
import json
import logging
import re
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from . import db, jobs

log = logging.getLogger("don_patcher.schedules")

DAY_NAMES = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
MODES = ("security", "all")
REBOOTS = ("never", "if_required", "always")
TARGETS = ("all", "group", "hosts")
# A run missed while don-patcher was down is skipped if it is more than this late.
MISSED_GRACE = timedelta(hours=1)
_TIME = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
_DB_FMT = "%Y-%m-%d %H:%M:%S"


def _to_db(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime(_DB_FMT)


def _from_db(value: str) -> datetime:
    return datetime.strptime(value, _DB_FMT).replace(tzinfo=timezone.utc)


def next_run(days: list[int], time_of_day: str, tz: str, after: datetime) -> datetime:
    """First matching local weekday/time strictly after `after`, returned in UTC."""
    zone = ZoneInfo(tz)
    local = after.astimezone(zone)
    hour, minute = map(int, time_of_day.split(":"))
    for offset in range(8):
        day = (local + timedelta(days=offset)).date()
        if day.weekday() in days:
            candidate = datetime(day.year, day.month, day.day, hour, minute, tzinfo=zone)
            if candidate > local:
                return candidate.astimezone(timezone.utc)
    raise ValueError("Schedule has no days selected")


def validate(body: dict) -> dict:
    """Normalise and check a schedule definition from the API. Raises ValueError."""
    name = (body.get("name") or "").strip()
    if not 1 <= len(name) <= 100:
        raise ValueError("Give the schedule a name (up to 100 characters)")
    days = sorted({int(d) for d in body.get("days") or []})
    if not days or any(d not in range(7) for d in days):
        raise ValueError("Pick at least one day")
    time_of_day = (body.get("time") or "").strip()
    if not _TIME.match(time_of_day):
        raise ValueError("Time must be HH:MM (24-hour)")
    tz = (body.get("timezone") or "UTC").strip()
    try:
        ZoneInfo(tz)
    except (ZoneInfoNotFoundError, ValueError):
        raise ValueError(f"Unknown time zone {tz!r}") from None
    mode, reboot = body.get("mode"), body.get("reboot")
    if mode not in MODES:
        raise ValueError("Mode must be security or all")
    if reboot not in REBOOTS:
        raise ValueError("Invalid reboot option")
    target_type = body.get("target_type")
    if target_type not in TARGETS:
        raise ValueError("Invalid target")
    target_value = body.get("target_value")
    if target_type == "group":
        target_value = (target_value or "").strip()
        if not db.one("SELECT 1 FROM hosts WHERE group_name = ?", (target_value,)):
            raise ValueError(f"No hosts in group {target_value!r}")
    elif target_type == "hosts":
        ids = sorted({int(i) for i in target_value or []})
        found = {r["id"] for r in db.query(f"SELECT id FROM hosts WHERE id IN ({','.join('?' * len(ids))})", ids)} if ids else set()
        if not ids or found != set(ids):
            raise ValueError("Pick at least one existing host")
        target_value = ",".join(map(str, ids))
    else:
        target_value = ""
    keep = int(body.get("keep_snapshots") or 2)
    if not 1 <= keep <= 10:
        raise ValueError("Keep between 1 and 10 automatic snapshots")
    return {"name": name, "enabled": int(bool(body.get("enabled", True))), "days": ",".join(map(str, days)),
            "time": time_of_day, "timezone": tz, "target_type": target_type, "target_value": target_value,
            "mode": mode, "reboot": reboot, "snapshot": int(bool(body.get("snapshot"))), "keep_snapshots": keep}


def _days(schedule: dict) -> list[int]:
    return [int(d) for d in schedule["days"].split(",") if d != ""]


def target_hosts(schedule: dict) -> list[dict]:
    if schedule["target_type"] == "group":
        return db.query("SELECT * FROM hosts WHERE group_name = ? ORDER BY name", (schedule["target_value"],))
    if schedule["target_type"] == "hosts":
        ids = [int(i) for i in schedule["target_value"].split(",") if i]
        if not ids:
            return []
        return db.query(f"SELECT * FROM hosts WHERE id IN ({','.join('?' * len(ids))}) ORDER BY name", ids)
    return db.query("SELECT * FROM hosts ORDER BY name")


def save(values: dict, schedule_id: int | None = None) -> int:
    values = dict(values)
    values["next_run"] = _to_db(next_run(_days(values), values["time"], values["timezone"], datetime.now(timezone.utc))) \
        if values["enabled"] else None
    cols = list(values)
    if schedule_id is None:
        return db.execute(f"INSERT INTO schedules({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})",
                          [values[c] for c in cols])
    db.execute(f"UPDATE schedules SET {', '.join(f'{c} = ?' for c in cols)} WHERE id = ?",
               [values[c] for c in cols] + [schedule_id])
    return schedule_id


def fire(schedule: dict, trigger: str = "schedule") -> list[int]:
    """Queue a patch job for every target host. Returns the job ids."""
    job_ids = []
    for host in target_hosts(schedule):
        params = {"schedule_id": schedule["id"], "schedule_name": schedule["name"], "scan_first": True,
                  "snapshot": bool(schedule["snapshot"]), "keep_snapshots": schedule["keep_snapshots"]}
        job_ids.append(jobs.enqueue(host["id"], "patch", mode=schedule["mode"], reboot=schedule["reboot"],
                                    user=f"{trigger}: {schedule['name']}", params=params))
    db.execute("UPDATE schedules SET last_run = ?, last_result = ? WHERE id = ?",
               (db.now(), json.dumps({"jobs": job_ids, "trigger": trigger}), schedule["id"]))
    log.info("Schedule %r queued %d patch job(s)", schedule["name"], len(job_ids))
    return job_ids


def tick(now: datetime | None = None) -> None:
    """Fire every enabled schedule that is due, then work out its next run."""
    now = now or datetime.now(timezone.utc)
    for schedule in db.query("SELECT * FROM schedules WHERE enabled = 1 AND next_run IS NOT NULL AND next_run <= ?",
                             (_to_db(now),)):
        due = _from_db(schedule["next_run"])
        if now - due <= MISSED_GRACE:
            fire(schedule)
        else:
            log.warning("Schedule %r missed its run at %s (don-patcher was not running); skipped",
                        schedule["name"], schedule["next_run"])
            db.execute("UPDATE schedules SET last_result = ? WHERE id = ?",
                       (json.dumps({"missed": schedule["next_run"]}), schedule["id"]))
        upcoming = next_run(_days(schedule), schedule["time"], schedule["timezone"], now)
        db.execute("UPDATE schedules SET next_run = ? WHERE id = ?", (_to_db(upcoming), schedule["id"]))


async def loop() -> None:
    while True:
        try:
            tick()
        except Exception:
            log.exception("Schedule check failed")
        await asyncio.sleep(30)


def describe(schedule: dict) -> dict:
    """Schedule row plus what the UI needs: host count and how its last run went."""
    out = dict(schedule)
    out["days"] = _days(schedule)
    out["host_count"] = len(target_hosts(schedule))
    result = json.loads(schedule["last_result"] or "{}")
    out["missed"] = result.get("missed")
    job_ids = result.get("jobs") or []
    if job_ids:
        rows = db.query(f"SELECT status FROM jobs WHERE id IN ({','.join('?' * len(job_ids))})", job_ids)
        counts: dict[str, int] = {}
        for r in rows:
            counts[r["status"]] = counts.get(r["status"], 0) + 1
        out["last_jobs"] = counts
        out["last_trigger"] = result.get("trigger")
    return out


def for_host(host: dict) -> list[dict]:
    return [{"id": s["id"], "name": s["name"], "next_run": s["next_run"], "mode": s["mode"]}
            for s in db.query("SELECT * FROM schedules WHERE enabled = 1 ORDER BY next_run")
            if any(h["id"] == host["id"] for h in target_hosts(s))]
