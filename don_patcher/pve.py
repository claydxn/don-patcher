"""Proxmox VE integration: backup jobs, backup archives, snapshots and tasks.

Everything goes through `pvesh` over the existing root SSH connection to a
Proxmox host, so no API token is needed. Inventory is collected in the
background and cached in the database; actions run as jobs and follow the
resulting Proxmox task until it finishes.
"""

import asyncio
import json
import logging
import re
import shlex
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from . import config, db, ssh

log = logging.getLogger("don_patcher.pve")

SNAPSHOT_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{1,39}$")
_SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_UPID = re.compile(r"^UPID:([A-Za-z0-9._-]+):")
# UPID:node:pid:pstart:starttime:type:id:user:  (user may be an API token, user@realm!token)
_UPID_FULL = re.compile(r"^UPID:[A-Za-z0-9._-]+:[0-9A-Fa-f]+:[0-9A-Fa-f]+:[0-9A-Fa-f]+:[A-Za-z0-9_-]+:"
                        r"[A-Za-z0-9._-]*:[A-Za-z0-9._@!-]+:$")
_START = re.compile(r"Starting Backup of VM (\d+)")
_FAILED = re.compile(r"Backup of VM (\d+) failed - (.*)")
GUEST_TYPES = ("lxc", "qemu")
FAILURE_LOOKBACK_DAYS = 7

_locks: dict[int, asyncio.Lock] = defaultdict(asyncio.Lock)
_background: set[asyncio.Task] = set()


class PVEError(Exception):
    pass


def pvesh_command(method: str, path: str, **params) -> str:
    args = ["pvesh", method, path]
    for key, value in params.items():
        if value is None or value is False:
            continue
        args += [f"--{key}", "1" if value is True else str(value)]
    args += ["--output-format", "json"]
    return " ".join(shlex.quote(a) for a in args)


async def pvesh(conn, user: str, method: str, path: str, timeout: float = 120, **params):
    code, out, err = await ssh.run(conn, pvesh_command(method, path, **params), root=True, user=user, timeout=timeout)
    if code != 0:
        raise PVEError(f"pvesh {method} {path}: {(err or out).strip()[-400:]}")
    out = out.strip()
    return json.loads(out) if out else None


def is_pve(host: dict) -> bool:
    return host.get("release_product") == "proxmox-ve"


def pve_hosts() -> list[dict]:
    return db.query("SELECT * FROM hosts WHERE release_product = 'proxmox-ve' ORDER BY name")


# ---------------------------------------------------------------- collection

def parse_task_log(lines: list[str]) -> tuple[list[int], dict[int, str]]:
    """Return (guests the vzdump run covered, {vmid: failure message})."""
    covered, failures = [], {}
    for line in lines:
        if m := _START.search(line):
            covered.append(int(m.group(1)))
        if m := _FAILED.search(line):
            failures[int(m.group(1))] = m.group(2).strip()
    return covered, failures


def _describe_job(job: dict) -> str:
    if job.get("all"):
        exclude = job.get("exclude")
        return "All guests" + (f" except {exclude}" if exclude else "")
    if job.get("pool"):
        return f"Pool {job['pool']}"
    return f"Guests {job.get('vmid', '')}".strip()


def _prune(job: dict) -> dict:
    prune = job.get("prune-backups")
    if isinstance(prune, str):
        prune = dict(part.split("=", 1) for part in prune.split(",") if "=" in part)
    return prune or {}


def _retention(job: dict) -> str:
    prune = _prune(job)
    if prune:
        return ", ".join(f"{k}={v}" for k, v in prune.items())
    return f"keep {job['maxfiles']}" if job.get("maxfiles") else "storage default"


# ---------------------------------------------------------------- expected backup cadence

_DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
_KEYWORDS = {"minutely": 1 / 60, "hourly": 1, "daily": 24, "weekly": 168, "monthly": 744, "quarterly": 2232,
             "semiannually": 4392, "semi-annually": 4392, "yearly": 8784, "annually": 8784}
_RETENTION_UNITS = (("keep-hourly", 1), ("keep-daily", 24), ("keep-weekly", 168), ("keep-monthly", 744),
                    ("keep-yearly", 8784))


def _max_cyclic_gap(values: list[int], period: int) -> int:
    values = sorted(set(values))
    if len(values) < 2:
        return period
    return max((b - a) % period or period for a, b in zip(values, values[1:] + values[:1]))


def _parse_days(token: str) -> list[int] | None:
    days = []
    for part in token.split(","):
        if ".." in part:
            start, end = part.split("..", 1)
            if start[:3] not in _DAYS or end[:3] not in _DAYS:
                return None
            i, j = _DAYS.index(start[:3]), _DAYS.index(end[:3])
            days += [(i + k) % 7 for k in range((j - i) % 7 + 1)]
        elif part[:3] in _DAYS:
            days.append(_DAYS.index(part[:3]))
        else:
            return None
    return days


def _hour_gap(token: str | None) -> float | None:
    """Longest gap in hours between runs within a day, from the time part of a calendar event."""
    if not token:
        return 24
    hour = token.split(":")[0]
    if hour == "*":
        return 1
    if "/" in hour:
        step = hour.split("/", 1)[1]
        return int(step) if step.isdigit() and int(step) > 0 else None
    hours = []
    for part in hour.split(","):
        if ".." in part:
            a, b = part.split("..", 1)
            if not (a.isdigit() and b.isdigit()):
                return None
            hours += range(int(a), int(b) + 1)
        elif part.isdigit():
            hours.append(int(part))
        else:
            return None
    return _max_cyclic_gap(hours, 24)


def schedule_interval_hours(schedule: str | None) -> float | None:
    """Longest expected gap between runs of a Proxmox calendar event, e.g. 'mon..fri 02:00' -> 72.

    Returns None when the schedule can't be interpreted.
    """
    spec = (schedule or "").strip().lower()
    if not spec:
        return None
    if spec in _KEYWORDS:
        return _KEYWORDS[spec]
    days, time_token = None, None
    for token in spec.split():
        if token[0].isalpha():
            days = _parse_days(token)
            if days is None:
                return None
        elif re.match(r"^[\d*]+-[\d*]+-?", token):
            day_of_month = token.split("-")[-1]
            if day_of_month != "*":
                return 744  # pinned to days of the month: treat as monthly
        else:
            time_token = token
    hour_gap = _hour_gap(time_token)
    if hour_gap is None:
        return None
    if days is None or len(set(days)) == 7:
        return hour_gap
    return max(_max_cyclic_gap(days, 7) * 24, hour_gap)


def retention_interval_hours(prune: dict | None) -> float | None:
    """Finest retention unit in use, e.g. keep-weekly only -> weekly backups are expected."""
    for key, hours in _RETENTION_UNITS:
        try:
            if int((prune or {}).get(key) or 0) > 0:
                return hours
        except ValueError:
            continue
    return None


def stale_after_hours(interval: float) -> float:
    """Allow one full interval plus some slack for long-running or slightly late jobs."""
    return interval + max(12, interval * 0.25)


def _ids(value) -> set[str]:
    return {v.strip() for v in str(value or "").split(",") if v.strip()}


def job_covers(job: dict, guest: dict) -> bool:
    if job.get("node") and job["node"] != guest["node"]:
        return False
    if job.get("all"):
        return str(guest["vmid"]) not in _ids(job.get("exclude"))
    if job.get("pool"):
        return guest.get("pool") == job["pool"]
    return str(guest["vmid"]) in _ids(job.get("vmids"))


def job_cadence(job: dict) -> tuple[float | None, str]:
    """Expected hours between backups for a job, and where that figure came from."""
    hours = schedule_interval_hours(job.get("schedule"))
    if hours:
        return hours, f"schedule {job.get('schedule')}"
    hours = retention_interval_hours(job.get("prune"))
    if hours:
        return hours, f"retention {job.get('retention')}"
    return None, "default"


async def collect(host: dict) -> dict:
    user = host["username"]
    async with ssh.session(host) as conn:
        sem = asyncio.Semaphore(6)  # sshd allows 10 sessions per connection by default

        async def get(path, **params):
            async with sem:
                return await pvesh(conn, user, "get", path, **params)

        async def maybe(path, default, **params):
            try:
                return await get(path, **params)
            except PVEError as exc:
                log.debug("%s: %s", path, exc)
                return default

        _, hostname, _ = await ssh.run(conn, "hostname", root=False, user=user, timeout=30)
        resources, jobs, not_backed, nodes = await asyncio.gather(
            get("/cluster/resources", type="vm"),
            maybe("/cluster/backup", []),
            maybe("/cluster/backup-info/not-backed-up", None),
            get("/nodes"),
        )
        online = [n["node"] for n in nodes if n.get("status") == "online"]

        storages: dict[str, dict] = {}
        targets: list[tuple[str, str, str]] = []
        for node, items in zip(online, await asyncio.gather(*(maybe(f"/nodes/{n}/storage", [], content="backup")
                                                                for n in online))):
            for s in items:
                if not s.get("active"):
                    continue
                key = s["storage"] if s.get("shared") else f"{s['storage']}@{node}"
                if key in storages:
                    storages[key]["nodes"].append(node)
                    continue
                storages[key] = {"key": key, "storage": s["storage"], "node": node, "nodes": [node],
                                 "type": s.get("type"), "shared": bool(s.get("shared")), "total": s.get("total"),
                                 "used": s.get("used"), "avail": s.get("avail"), "error": None}
                targets.append((key, node, s["storage"]))

        backups = []
        contents = await asyncio.gather(*(get(f"/nodes/{node}/storage/{name}/content", content="backup")
                                          for _, node, name in targets), return_exceptions=True)
        for (key, node, name), items in zip(targets, contents):
            if isinstance(items, Exception):
                storages[key]["error"] = str(items)
                continue
            for b in items or []:
                backups.append({
                    "volid": b["volid"], "storage": name, "node": node, "shared": storages[key]["shared"],
                    "vmid": b.get("vmid"), "ctime": b.get("ctime"), "size": b.get("size"),
                    "format": b.get("format"), "notes": b.get("notes"), "protected": bool(b.get("protected")),
                    "verification": (b.get("verification") or {}).get("state"),
                })

        guests = [r for r in resources if r.get("type") in GUEST_TYPES]

        async def guest_detail(g):
            base = f"/nodes/{g['node']}/{g['type']}/{g['vmid']}"
            snaps = await maybe(f"{base}/snapshot", [])
            ips: list[str] = []
            if g.get("status") == "running":
                if g["type"] == "lxc":
                    for iface in await maybe(f"{base}/interfaces", []) or []:
                        if iface.get("inet"):
                            ips.append(iface["inet"].split("/")[0])
                else:
                    agent = await maybe(f"{base}/agent/network-get-interfaces", {}) or {}
                    for iface in agent.get("result", []):
                        ips += [a["ip-address"] for a in iface.get("ip-addresses", [])
                                if a.get("ip-address-type") == "ipv4"]
            return [s for s in snaps or [] if s.get("name") != "current"], [ip for ip in ips if ip != "127.0.0.1"]

        details = await asyncio.gather(*(guest_detail(g) for g in guests))

        task_lists = await asyncio.gather(*(maybe(f"/nodes/{n}/tasks", [], typefilter="vzdump", limit=50)
                                            for n in online))
        tasks = []
        cutoff = time.time() - FAILURE_LOOKBACK_DAYS * 86400
        for node, items in zip(online, task_lists):
            for t in items or []:
                tasks.append({"upid": t["upid"], "node": node, "starttime": t.get("starttime"),
                              "endtime": t.get("endtime"), "status": t.get("status"),
                              "vmid": int(t["id"]) if str(t.get("id") or "").isdigit() else None,
                              "user": t.get("user"), "covered": [], "failures": {}})
        failed = [t for t in tasks if t["status"] not in (None, "OK") and (t["endtime"] or 0) >= cutoff]
        logs = await asyncio.gather(*(maybe(f"/nodes/{t['node']}/tasks/{t['upid']}/log", [], limit=5000)
                                      for t in failed))
        for t, lines in zip(failed, logs):
            t["covered"], t["failures"] = parse_task_log([l.get("t", "") for l in lines or []])
            if t["vmid"] and not t["failures"]:
                t["failures"] = {t["vmid"]: t["status"]}

    return {
        "ssh_node": hostname.strip(),
        "nodes": online,
        "guests": [{"vmid": g["vmid"], "name": g.get("name") or "", "type": g["type"], "node": g["node"],
                    "status": g.get("status"), "template": bool(g.get("template")), "pool": g.get("pool"),
                    "snapshots": [{"name": s["name"], "description": (s.get("description") or "").strip(),
                                   "snaptime": s.get("snaptime"), "parent": s.get("parent"),
                                   "vmstate": bool(s.get("vmstate"))} for s in snaps],
                    "ips": ips}
                   for g, (snaps, ips) in zip(guests, details)],
        "jobs": [{"id": j.get("id"), "enabled": bool(j.get("enabled", 1)), "schedule": j.get("schedule") or
                  " ".join(filter(None, [j.get("dow"), j.get("starttime")])), "next_run": j.get("next-run"),
                  "storage": j.get("storage"), "mode": j.get("mode", "snapshot"), "selection": _describe_job(j),
                  "retention": _retention(j), "comment": j.get("comment"), "node": j.get("node"),
                  "all": bool(j.get("all")), "exclude": j.get("exclude"), "vmids": j.get("vmid"),
                  "pool": j.get("pool"), "prune": _prune(j)} for j in jobs or []],
        "not_backed_up": None if not_backed is None else [int(g["vmid"]) for g in not_backed],
        "storages": list(storages.values()),
        "backups": backups,
        "tasks": sorted(tasks, key=lambda t: t["starttime"] or 0, reverse=True)[:60],
    }


async def refresh(host_id: int) -> None:
    """Re-read Proxmox data for one host and store it. Errors are recorded, not raised."""
    async with _locks[host_id]:
        host = db.one("SELECT * FROM hosts WHERE id = ?", (host_id,))
        if not host:
            return
        try:
            data = await collect(host)
        except Exception as exc:
            if not isinstance(exc, (ssh.SSHError, PVEError)):
                log.exception("Proxmox inventory for %s failed", host["name"])
            db.execute("INSERT INTO pve_inventory(host_id, error) VALUES (?, ?) "
                       "ON CONFLICT(host_id) DO UPDATE SET error = excluded.error", (host_id, str(exc)))
            return
        db.execute("INSERT INTO pve_inventory(host_id, collected, data, error) VALUES (?, ?, ?, NULL) "
                   "ON CONFLICT(host_id) DO UPDATE SET collected = excluded.collected, data = excluded.data, error = NULL",
                   (host_id, db.now(), json.dumps(data)))


def refresh_soon(host_id: int) -> None:
    task = asyncio.create_task(refresh(host_id))
    _background.add(task)
    task.add_done_callback(_background.discard)


async def refresh_due() -> None:
    cutoff = (datetime.now(timezone.utc) - timedelta(minutes=config.BACKUP_REFRESH_MINUTES)).strftime("%Y-%m-%d %H:%M:%S")
    for host in pve_hosts():
        row = db.one("SELECT collected FROM pve_inventory WHERE host_id = ?", (host["id"],))
        if not row or not row["collected"] or row["collected"] < cutoff:
            await refresh(host["id"])


def is_refreshing(host_id: int) -> bool:
    return _locks[host_id].locked()


# ---------------------------------------------------------------- summary

def _load(host_id: int) -> tuple[dict | None, dict | None]:
    row = db.one("SELECT * FROM pve_inventory WHERE host_id = ?", (host_id,))
    if not row:
        return None, None
    return row, json.loads(row["data"]) if row["data"] else None


def summarize(data: dict, now: float | None = None) -> dict:
    now = now or time.time()
    max_age = config.BACKUP_MAX_AGE_HOURS * 3600
    by_vmid: dict[int, list[dict]] = defaultdict(list)
    for b in sorted(data["backups"], key=lambda b: b.get("ctime") or 0, reverse=True):
        if b.get("vmid") is not None:
            by_vmid[int(b["vmid"])].append(b)

    last_failure: dict[int, dict] = {}
    for t in sorted(data["tasks"], key=lambda t: t.get("endtime") or 0):
        for vmid, message in t["failures"].items():
            last_failure[int(vmid)] = {"time": t["endtime"], "message": message, "upid": t["upid"], "node": t["node"]}

    unscheduled = set(data["not_backed_up"] or [])
    enabled_jobs = [j for j in data["jobs"] if j.get("enabled")]
    # Inventories cached before job selections were recorded can't be matched to guests yet.
    coverage_known = all("all" in j for j in data["jobs"])
    guests, counts = [], defaultdict(int)
    for g in sorted(data["guests"], key=lambda g: g["vmid"]):
        vmid = g["vmid"]
        backups = by_vmid.get(vmid, [])
        latest = backups[0] if backups else None
        failure = last_failure.get(vmid)
        if failure and latest and (failure["time"] or 0) < (latest["ctime"] or 0):
            failure = None

        covering = [j for j in enabled_jobs if job_covers(j, g)] if coverage_known else []
        cadences = [(hours, source, j) for j in covering for hours, source in [job_cadence(j)] if hours]
        if cadences:
            interval, source, job = min(cadences, key=lambda c: c[0])
            stale_after, cadence = stale_after_hours(interval), {"hours": interval, "source": source,
                                                                 "job": job.get("id"), "schedule": job.get("schedule")}
        else:
            stale_after, cadence = max_age / 3600, None
        if coverage_known:
            in_job = bool(covering)
        else:
            in_job = None if data["not_backed_up"] is None else vmid not in unscheduled
        age_hours = (now - latest["ctime"]) / 3600 if latest and latest.get("ctime") else None

        if g["template"]:
            status = "template"
        elif failure:
            status = "failed"
        elif not latest:
            status = "never"
        elif latest.get("verification") == "failed":
            status = "verify_failed"
        elif in_job is False:
            # Backups exist but nothing schedules new ones: kept on purpose, so don't judge their age.
            status = "unscheduled"
        elif age_hours > stale_after:
            status = "stale"
        else:
            status = "ok"
        guests.append({**g, "backup_status": status, "latest_backup": latest, "backups": backups,
                       "backup_count": len(backups), "failure": failure, "in_job": in_job,
                       "covering_jobs": [j.get("id") for j in covering], "cadence": cadence,
                       "stale_after_hours": round(stale_after, 1),
                       "age_hours": round(age_hours, 1) if age_hours is not None else None})
        if not g["template"]:
            counts["guests"] += 1
            counts[f"status_{status}"] += 1
            counts["not_in_job"] += in_job is False
            counts["snapshots"] += len(g["snapshots"])
            counts["old_snapshots"] += sum((now - (s["snaptime"] or now)) > 7 * 86400 for s in g["snapshots"])

    return {
        "summary": {
            "guests": counts["guests"],
            **{s: counts[f"status_{s}"] for s in ("ok", "stale", "failed", "verify_failed", "never")},
            "unscheduled": counts["not_in_job"],
            "snapshots": counts["snapshots"],
            "old_snapshots": counts["old_snapshots"],
        },
        "default_stale_hours": config.BACKUP_MAX_AGE_HOURS,
        "ssh_node": data["ssh_node"],
        "nodes": data["nodes"],
        "guests": guests,
        "jobs": data["jobs"],
        "storages": data["storages"],
        "tasks": data["tasks"][:25],
    }


def overview() -> list[dict]:
    result = []
    for host in pve_hosts():
        row, data = _load(host["id"])
        entry = {"host_id": host["id"], "host_name": host["name"], "address": host["address"],
                 "collected": row["collected"] if row else None, "error": row["error"] if row else None,
                 "refreshing": is_refreshing(host["id"])}
        if data:
            entry.update(summarize(data))
        result.append(entry)
    return result


def find_guest(host: dict) -> dict | None:
    """Match a managed host to the Proxmox guest it runs in, by IP address or name."""
    if is_pve(host):
        return None
    name = (host.get("name") or "").lower()
    by_name = None
    for pve_host in pve_hosts():
        _, data = _load(pve_host["id"])
        for g in (data or {}).get("guests", []):
            ref = {"pve_host_id": pve_host["id"], "pve_host_name": pve_host["name"], "node": g["node"],
                   "vmid": g["vmid"], "type": g["type"], "name": g["name"], "snapshots": g["snapshots"]}
            if host["address"] in g["ips"]:
                return ref
            if g["name"] and g["name"].lower() in (name, host["address"].lower()):
                by_name = by_name or ref
    return by_name


# ---------------------------------------------------------------- actions

ACTIONS = ("backup", "snapshot", "delete_snapshot", "rollback", "delete_backup")


def resolve_action(host_id: int, body: dict) -> dict:
    """Validate an action request against the cached inventory and return job parameters."""
    _, data = _load(host_id)
    if not data:
        raise ValueError("No Proxmox data yet; refresh first")
    action = body["action"]
    if action not in ACTIONS:
        raise ValueError(f"Unknown action {action!r}")

    if action == "delete_backup":
        backup = next((b for b in data["backups"] if b["volid"] == body.get("volid")), None)
        if not backup:
            raise ValueError("Backup not found; refresh and try again")
        if backup["protected"]:
            raise ValueError("This backup is protected; remove protection in Proxmox first")
        if not backup["shared"] and backup["node"] != data["ssh_node"]:
            raise ValueError(f"Backups on local storage of node {backup['node']} can only be deleted on that node")
        return {"action": action, "volid": backup["volid"], "storage": backup["storage"], "vmid": backup["vmid"]}

    guest = next((g for g in data["guests"] if g["vmid"] == body.get("vmid")), None)
    if not guest:
        raise ValueError("Guest not found; refresh and try again")
    params = {"action": action, "vmid": guest["vmid"], "node": guest["node"], "type": guest["type"],
              "name": guest["name"]}

    if action == "backup":
        storage = next((s for s in data["storages"] if s["storage"] == body.get("storage")
                        and (s["shared"] or s["node"] == guest["node"])), None)
        if not storage:
            raise ValueError("Choose a backup storage available on the guest's node")
        mode = body.get("mode") or "snapshot"
        if mode not in ("snapshot", "suspend", "stop"):
            raise ValueError("Invalid backup mode")
        params.update(storage=storage["storage"], storage_type=storage["type"], mode=mode)
    elif action == "snapshot":
        snapname = body.get("snapname") or ""
        if not SNAPSHOT_NAME.match(snapname):
            raise ValueError("Snapshot names must start with a letter and use 2-40 letters, digits, '-' or '_'")
        if any(s["name"] == snapname for s in guest["snapshots"]):
            raise ValueError(f"Snapshot {snapname} already exists")
        params.update(snapname=snapname, description=(body.get("description") or "")[:200])
    else:
        snapname = body.get("snapname")
        if not any(s["name"] == snapname for s in guest["snapshots"]):
            raise ValueError("Snapshot not found; refresh and try again")
        if action == "rollback" and str(body.get("confirm", "")).strip() != str(guest["vmid"]):
            raise ValueError(f"Type the guest ID ({guest['vmid']}) to confirm the rollback")
        params["snapname"] = snapname
    return params


def describe(params: dict) -> str:
    guest = f"{'CT' if params.get('type') == 'lxc' else 'VM'} {params.get('vmid')}"
    return {
        "backup": f"Backup {guest} to {params.get('storage')}",
        "snapshot": f"Snapshot {guest} '{params.get('snapname')}'",
        "delete_snapshot": f"Delete snapshot '{params.get('snapname')}' of {guest}",
        "rollback": f"Roll back {guest} to '{params.get('snapname')}'",
        "delete_backup": f"Delete backup {params.get('volid')}",
    }.get(params.get("action"), params.get("action", ""))


async def follow_task(conn, user: str, upid: str, write) -> None:
    m = _UPID.match(upid or "")
    if not m:
        raise PVEError(f"Unexpected task id: {upid!r}")
    path = f"/nodes/{m.group(1)}/tasks/{upid}"
    start = 0
    while True:
        status = await pvesh(conn, user, "get", f"{path}/status")
        while True:
            lines = await pvesh(conn, user, "get", f"{path}/log", start=start, limit=500) or []
            lines = [l for l in lines if l.get("t") != "no content"]
            for line in lines:
                write(line.get("t", "") + "\n")
            if lines:
                start = lines[-1]["n"]
            if len(lines) < 500:
                break
        if status.get("status") == "stopped":
            break
        await asyncio.sleep(3)
    exit_status = status.get("exitstatus") or "unknown"
    if exit_status != "OK" and not exit_status.startswith("WARNINGS"):
        raise RuntimeError(f"Proxmox task failed: {exit_status}")
    write(f"Proxmox task finished: {exit_status}\n")


async def run_action(host: dict, params: dict, write) -> None:
    for key in ("node", "type", "storage", "snapname"):
        if params.get(key) is not None and not _SAFE_NAME.match(str(params[key])):
            raise ValueError(f"Invalid {key}")
    if params.get("type") and params["type"] not in GUEST_TYPES:
        raise ValueError("Invalid guest type")
    user = host["username"]
    action = params["action"]
    guest_path = f"/nodes/{params.get('node')}/{params.get('type')}/{int(params.get('vmid') or 0)}"
    write(describe(params) + "\n" + "-" * 60 + "\n")

    async with ssh.session(host) as conn:
        upid = None
        if action == "backup":
            extra = {} if params.get("storage_type") == "pbs" else {"compress": "zstd"}
            upid = await pvesh(conn, user, "create", f"/nodes/{params['node']}/vzdump", vmid=int(params["vmid"]),
                               storage=params["storage"], mode=params["mode"], **extra)
        elif action == "snapshot":
            upid = await pvesh(conn, user, "create", f"{guest_path}/snapshot", snapname=params["snapname"],
                               description=params.get("description") or None)
        elif action == "delete_snapshot":
            upid = await pvesh(conn, user, "delete", f"{guest_path}/snapshot/{params['snapname']}")
        elif action == "rollback":
            upid = await pvesh(conn, user, "create", f"{guest_path}/snapshot/{params['snapname']}/rollback")
        elif action == "delete_backup":
            # pvesm takes the volume id directly; the REST path form can't carry the '/' inside volids.
            code, out, err = await ssh.run(conn, f"pvesm free {shlex.quote(params['volid'])}",
                                           root=True, user=user, timeout=600)
            write(out + err)
            if code != 0:
                raise RuntimeError(f"pvesm free failed (exit {code})")
            write("Backup deleted.\n")
        else:
            raise ValueError(f"Unknown action {action!r}")
        if isinstance(upid, str) and upid.startswith("UPID:"):
            await follow_task(conn, user, upid, write)


async def task_log(host: dict, upid: str) -> list[str]:
    if not _UPID_FULL.match(upid or ""):
        raise ValueError("Invalid task id")
    node = _UPID.match(upid).group(1)
    async with ssh.session(host) as conn:
        lines = await pvesh(conn, host["username"], "get", f"/nodes/{node}/tasks/{upid}/log", limit=10000)
    return [l.get("t", "") for l in lines or []]
