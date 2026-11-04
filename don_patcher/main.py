import asyncio
import logging
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.sessions import SessionMiddleware

from . import __version__, auth, config, cves, db, jobs, pve, releases, schedules, ssh

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("don_patcher.main")

STATIC_DIR = Path(__file__).parent / "static"
CSRF_HEADER = "x-don-patcher"


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init()
    auth.ensure_admin()
    ssh.ensure_client_key()
    jobs.init()
    releases.load_cache()
    cves.load_kev()
    background = [asyncio.create_task(jobs.scheduler()), asyncio.create_task(schedules.loop())]
    yield
    for task in background:
        task.cancel()


app = FastAPI(title="don-patcher", version=__version__, lifespan=lifespan,
              docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(SessionMiddleware, secret_key=auth.secret_key(), session_cookie="don-patcher",
                   same_site="strict", https_only=config.COOKIE_SECURE, max_age=config.SESSION_HOURS * 3600)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'"
    # Revalidate (cheap 304 via ETag) on every load so browsers pick up new UI after an upgrade.
    response.headers.setdefault("Cache-Control", "no-cache")
    return response


def _check_csrf(request: Request) -> None:
    # Cross-site forms can't set custom headers, so requiring one blocks CSRF on state-changing calls.
    if request.method not in ("GET", "HEAD") and request.headers.get(CSRF_HEADER) != "1":
        raise HTTPException(403, "Missing CSRF header")


def current_user(request: Request) -> str:
    _check_csrf(request)
    user = request.session.get("user")
    if not user:
        raise HTTPException(401, "Not logged in")
    return user


# ---------------------------------------------------------------- models

HOSTNAME_RE = r"^[A-Za-z0-9.:\-\[\]_]+$"


class HostIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    address: str = Field(min_length=1, max_length=255, pattern=HOSTNAME_RE)
    port: int = Field(22, ge=1, le=65535)
    username: str = Field("root", min_length=1, max_length=32, pattern=r"^[a-z_][a-z0-9_.-]*$")
    group_name: str = Field("", max_length=50)


Reboot = Literal["never", "if_required", "always"]


class PatchIn(BaseModel):
    mode: Literal["all", "security", "packages"]
    packages: list[str] = Field(default_factory=list, max_length=2000)
    reboot: Reboot = "never"


class ReleaseUpgradeIn(BaseModel):
    target: str = Field(max_length=20)
    reboot: Literal["always", "never"] = "always"
    confirm: str = Field(max_length=100)
    snapshot: bool = False


class ScheduleIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    enabled: bool = True
    days: list[int] = Field(min_length=1, max_length=7)
    time: str = Field(max_length=5)
    timezone: str = Field("UTC", max_length=64)
    target_type: Literal["all", "group", "hosts"] = "all"
    target_value: str | list[int] | None = None
    mode: Literal["security", "all"] = "security"
    reboot: Reboot = "if_required"
    snapshot: bool = False
    keep_snapshots: int = Field(2, ge=1, le=10)


class PveActionIn(BaseModel):
    action: Literal["backup", "snapshot", "delete_snapshot", "rollback", "delete_backup"]
    vmid: int | None = None
    storage: str | None = Field(None, max_length=100)
    mode: Literal["snapshot", "suspend", "stop"] = "snapshot"
    snapname: str | None = Field(None, max_length=40)
    description: str | None = Field(None, max_length=200)
    volid: str | None = Field(None, max_length=500)
    confirm: str | None = Field(None, max_length=20)


class BulkIn(BaseModel):
    host_ids: list[int] = Field(min_length=1, max_length=1000)
    action: Literal["scan", "patch"]
    mode: Literal["all", "security"] = "security"
    reboot: Reboot = "never"


class LoginIn(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)


class PasswordIn(BaseModel):
    current_password: str = Field(max_length=256)
    new_password: str = Field(min_length=10, max_length=256)


# ---------------------------------------------------------------- auth

_failed_logins: dict[str, list[float]] = {}


@app.post("/api/login")
async def login(body: LoginIn, request: Request):
    _check_csrf(request)
    ip = request.client.host if request.client else "?"
    recent = [t for t in _failed_logins.get(ip, []) if time.time() - t < 900]
    if len(recent) >= 10:
        raise HTTPException(429, "Too many failed attempts; try again later")
    user = auth.authenticate(body.username, body.password)
    if not user:
        _failed_logins[ip] = recent + [time.time()]
        await asyncio.sleep(1)
        raise HTTPException(401, "Invalid username or password")
    _failed_logins.pop(ip, None)
    request.session.clear()
    request.session["user"] = user["username"]
    return {"user": user["username"]}


@app.post("/api/logout")
async def logout(request: Request):
    _check_csrf(request)
    request.session.clear()
    return {"ok": True}


@app.get("/api/me")
async def me(user: str = Depends(current_user)):
    return {"user": user, "version": __version__,
            "initial_password_pending": config.INITIAL_PASSWORD_FILE.exists()}


@app.post("/api/password")
async def change_password(body: PasswordIn, user: str = Depends(current_user)):
    if not auth.authenticate(user, body.current_password):
        raise HTTPException(400, "Current password is incorrect")
    auth.change_password(user, body.new_password)
    return {"ok": True}


# ---------------------------------------------------------------- hosts

def _host_or_404(host_id: int) -> dict:
    host = db.one("SELECT * FROM hosts WHERE id = ?", (host_id,))
    if not host:
        raise HTTPException(404, "Host not found")
    return host


def _busy_hosts() -> dict[int, str]:
    rows = db.query("SELECT host_id, kind FROM jobs WHERE status IN ('queued', 'running') AND kind != 'pve' ORDER BY id")
    return {r["host_id"]: r["kind"] for r in rows}


def _all_hosts() -> list[dict]:
    busy = _busy_hosts()
    hosts = db.query("SELECT * FROM hosts ORDER BY group_name, name")
    for h in hosts:
        h["busy"] = busy.get(h["id"])
        h["release"] = releases.status_for(h)
    return hosts


@app.get("/api/hosts")
async def list_hosts(user: str = Depends(current_user)):
    return _all_hosts()


@app.post("/api/hosts")
async def create_host(body: HostIn, user: str = Depends(current_user)):
    host_id = db.execute("INSERT INTO hosts(name, address, port, username, group_name) VALUES (?, ?, ?, ?, ?)",
                         (body.name, body.address, body.port, body.username, body.group_name))
    jobs.enqueue(host_id, "scan", user=user)
    return _host_or_404(host_id)


@app.get("/api/hosts/{host_id}")
async def get_host(host_id: int, user: str = Depends(current_user)):
    host = _host_or_404(host_id)
    host["busy"] = _busy_hosts().get(host_id)
    host["release"] = releases.status_for(host)
    host["upgrade_plan"] = releases.upgrade_plan(host) if host["os_family"] else None
    host["pve_guest"] = pve.find_guest(host)
    host["schedules"] = schedules.for_host(host)
    host["cves"] = await asyncio.to_thread(cves.host_summary, host_id)
    host["updates"] = db.query("SELECT * FROM updates WHERE host_id = ? ORDER BY security DESC, kind, package", (host_id,))
    host["jobs"] = db.query("SELECT id, kind, mode, status, created_by, created, finished, params FROM jobs "
                            "WHERE host_id = ? ORDER BY id DESC LIMIT 15", (host_id,))
    return host


@app.put("/api/hosts/{host_id}")
async def update_host(host_id: int, body: HostIn, user: str = Depends(current_user)):
    host = _host_or_404(host_id)
    # A new address or port means a different SSH endpoint, so the pinned key no longer applies.
    reset_key = host["address"] != body.address or host["port"] != body.port
    db.execute("UPDATE hosts SET name = ?, address = ?, port = ?, username = ?, group_name = ?"
               + (", host_key = NULL" if reset_key else "") + " WHERE id = ?",
               (body.name, body.address, body.port, body.username, body.group_name, host_id))
    return _host_or_404(host_id)


@app.delete("/api/hosts/{host_id}")
async def delete_host(host_id: int, user: str = Depends(current_user)):
    _host_or_404(host_id)
    if _busy_hosts().get(host_id):
        raise HTTPException(409, "Host has a job in progress")
    db.execute("DELETE FROM hosts WHERE id = ?", (host_id,))
    return {"ok": True}


@app.post("/api/hosts/{host_id}/forget-key")
async def forget_host_key(host_id: int, user: str = Depends(current_user)):
    _host_or_404(host_id)
    db.execute("UPDATE hosts SET host_key = NULL WHERE id = ?", (host_id,))
    return {"ok": True}


@app.post("/api/hosts/{host_id}/scan")
async def scan_host(host_id: int, user: str = Depends(current_user)):
    _host_or_404(host_id)
    return {"job_id": jobs.enqueue(host_id, "scan", user=user)}


@app.post("/api/hosts/{host_id}/patch")
async def patch_host(host_id: int, body: PatchIn, user: str = Depends(current_user)):
    host = _host_or_404(host_id)
    if not host["os_family"]:
        raise HTTPException(400, "Scan the host successfully before patching")
    if body.mode == "packages" and not body.packages:
        raise HTTPException(400, "No packages selected")
    job_id = jobs.enqueue(host_id, "patch", mode=body.mode, packages=body.packages, reboot=body.reboot, user=user)
    return {"job_id": job_id}


@app.post("/api/hosts/{host_id}/release-upgrade")
async def release_upgrade(host_id: int, body: ReleaseUpgradeIn, user: str = Depends(current_user)):
    host = _host_or_404(host_id)
    if body.confirm.strip() != host["name"]:
        raise HTTPException(400, "Type the host name exactly to confirm the release upgrade")
    if not host["os_family"]:
        raise HTTPException(400, "Scan the host successfully before upgrading")
    if _busy_hosts().get(host_id):
        raise HTTPException(409, "Host has a job in progress")
    plan = releases.upgrade_plan(host)
    if not plan["available"]:
        raise HTTPException(400, plan["reason"])
    if plan["target"] != body.target:
        raise HTTPException(409, f"The upgrade target is now {plan['target']}; reload the page")
    params = None
    if body.snapshot:
        guest = pve.find_guest(host)
        if not guest:
            raise HTTPException(400, "This host isn't matched to a Proxmox guest, so it can't be snapshotted")
        snapname = f"pre-upgrade-{plan['target'].replace('.', '-')}-{db.now()[:16].replace(' ', '-').replace(':', '')}"
        params = {"snapshot": {"pve_host_id": guest["pve_host_id"], "action": "snapshot", "node": guest["node"],
                               "type": guest["type"], "vmid": guest["vmid"], "name": guest["name"],
                               "snapname": snapname[:40],
                               "description": f"don-patcher: before upgrade to {plan['target']}"}}
    job_id = jobs.enqueue(host_id, "release_upgrade", mode=plan["target"], reboot=body.reboot, user=user,
                          params=params)
    return {"job_id": job_id}


# ---------------------------------------------------------------- patch schedules

def _schedule_or_404(schedule_id: int) -> dict:
    row = db.one("SELECT * FROM schedules WHERE id = ?", (schedule_id,))
    if not row:
        raise HTTPException(404, "Schedule not found")
    return row


@app.get("/api/schedules")
async def list_schedules(user: str = Depends(current_user)):
    return [schedules.describe(s) for s in db.query("SELECT * FROM schedules ORDER BY name")]


@app.post("/api/schedules")
async def create_schedule(body: ScheduleIn, user: str = Depends(current_user)):
    try:
        schedule_id = schedules.save(schedules.validate(body.model_dump()))
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return schedules.describe(_schedule_or_404(schedule_id))


@app.put("/api/schedules/{schedule_id}")
async def update_schedule(schedule_id: int, body: ScheduleIn, user: str = Depends(current_user)):
    _schedule_or_404(schedule_id)
    try:
        schedules.save(schedules.validate(body.model_dump()), schedule_id)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return schedules.describe(_schedule_or_404(schedule_id))


@app.delete("/api/schedules/{schedule_id}")
async def delete_schedule(schedule_id: int, user: str = Depends(current_user)):
    _schedule_or_404(schedule_id)
    db.execute("DELETE FROM schedules WHERE id = ?", (schedule_id,))
    return {"ok": True}


@app.post("/api/schedules/{schedule_id}/run")
async def run_schedule(schedule_id: int, user: str = Depends(current_user)):
    job_ids = schedules.fire(_schedule_or_404(schedule_id), trigger=f"run now by {user}")
    return {"job_ids": job_ids}


# ---------------------------------------------------------------- vulnerabilities

Severity = Literal["negligible", "unknown", "low", "medium", "high", "critical"]


@app.get("/api/cves")
def list_cves(state: Literal["live", "resolved"] = "live", host_id: int | None = None,
                    min_severity: Severity = "low", fixable: bool = False, kev: bool = False, q: str = "",
                    limit: int = 300, user: str = Depends(current_user)):
    return cves.report(state, host_id, min_severity, fixable, kev, q[:100], min(max(limit, 1), 2000))


@app.get("/api/cves/summary")
def cve_summary(user: str = Depends(current_user)):
    return cves.summary()


@app.get("/api/cves/detail")
def cve_detail(key: str, user: str = Depends(current_user)):
    found = cves.detail(key[:100])
    if not found:
        raise HTTPException(404, "Not found on any host")
    return found


@app.post("/api/cves/assess")
async def cve_assess(host_id: int | None = None, user: str = Depends(current_user)):
    if not config.CVE_ENABLED:
        raise HTTPException(400, "CVE lookups are disabled (DON_PATCHER_CVE_ENABLED=false)")
    ids = [host_id] if host_id is not None else [r["host_id"] for r in db.query("SELECT host_id FROM host_inventory")]
    for hid in ids:
        cves.assess_soon(hid)
    return {"queued": len(ids)}


class AutoFixIn(BaseModel):
    enabled: bool
    reboot: Reboot = "never"
    snapshot: bool = False
    keep_snapshots: int = Field(2, ge=1, le=10)


@app.get("/api/cves/auto-fix")
async def get_auto_fix(user: str = Depends(current_user)):
    return cves.auto_fix_settings()


@app.put("/api/cves/auto-fix")
async def put_auto_fix(body: AutoFixIn, user: str = Depends(current_user)):
    settings = cves.save_auto_fix_settings(body.model_dump())
    log.info("%s set CVE auto-fix to %s", user, settings)
    # Act on anything already waiting rather than at the next scheduler pass.
    return {**settings, "queued": len(await jobs.auto_fix_exploited())}


class CveFixIn(BaseModel):
    key: str = Field(max_length=100)
    host_id: int | None = None
    reboot: Reboot = "if_required"


@app.post("/api/cves/fix")
async def cve_fix(body: CveFixIn, user: str = Depends(current_user)):
    """Upgrade the affected packages on every host (or one host) where a fix for this CVE is available."""
    group = next((g for g in await asyncio.to_thread(cves.grouped, "live") if g["key"] == body.key), None)
    if group is None:
        raise HTTPException(404, "This vulnerability isn't live on any host")
    targets: dict[int, list[str]] = {}
    for h in group["hosts"]:
        if h["fixed"] and h["resolved"] is None and body.host_id in (None, h["host_id"]):
            targets.setdefault(h["host_id"], []).append(h["package"])
    if not targets:
        raise HTTPException(400, "No fix is available for the selected host(s) yet")
    queued = []
    for hid, packages in targets.items():
        host = _host_or_404(hid)
        if not host["os_family"]:
            continue
        job_id = jobs.enqueue(hid, "patch", mode="cve", packages=sorted(set(packages)), reboot=body.reboot,
                              user=user, params={"cve": body.key})
        queued.append({"host_id": hid, "host_name": host["name"], "job_id": job_id})
    return {"jobs": queued}


# ---------------------------------------------------------------- Proxmox backups

def _pve_host_or_404(host_id: int) -> dict:
    host = _host_or_404(host_id)
    if not pve.is_pve(host):
        raise HTTPException(404, "Not a Proxmox VE host")
    return host


@app.get("/api/backups")
async def backups(user: str = Depends(current_user)):
    return pve.overview()


@app.post("/api/backups/{host_id}/refresh")
async def refresh_backups(host_id: int, user: str = Depends(current_user)):
    _pve_host_or_404(host_id)
    try:
        await asyncio.wait_for(pve.refresh(host_id), timeout=180)
    except asyncio.TimeoutError:
        raise HTTPException(504, "Proxmox did not respond in time; the refresh continues in the background")
    return {"ok": True}


@app.post("/api/backups/{host_id}/action")
async def backup_action(host_id: int, body: PveActionIn, user: str = Depends(current_user)):
    _pve_host_or_404(host_id)
    try:
        params = pve.resolve_action(host_id, body.model_dump())
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return {"job_id": jobs.enqueue(host_id, "pve", mode=params["action"], user=user, params=params)}


@app.get("/api/backups/{host_id}/task-log")
async def backup_task_log(host_id: int, upid: str, user: str = Depends(current_user)):
    host = _pve_host_or_404(host_id)
    try:
        return {"lines": await pve.task_log(host, upid)}
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    except (ssh.SSHError, pve.PVEError) as exc:
        raise HTTPException(502, str(exc))


@app.post("/api/bulk")
async def bulk(body: BulkIn, user: str = Depends(current_user)):
    job_ids, skipped = [], []
    for host_id in body.host_ids:
        host = db.one("SELECT id, os_family FROM hosts WHERE id = ?", (host_id,))
        if not host:
            continue
        if body.action == "scan":
            job_ids.append(jobs.enqueue(host_id, "scan", user=user))
        elif host["os_family"]:
            job_ids.append(jobs.enqueue(host_id, "patch", mode=body.mode, reboot=body.reboot, user=user))
        else:
            skipped.append(host_id)
    return {"job_ids": job_ids, "skipped": skipped}


# ---------------------------------------------------------------- jobs & misc

@app.get("/api/jobs")
async def list_jobs(host_id: int | None = None, limit: int = 100, user: str = Depends(current_user)):
    sql = ("SELECT j.id, j.host_id, h.name AS host_name, j.kind, j.mode, j.reboot, j.status, j.created_by, "
           "j.created, j.started, j.finished, j.params FROM jobs j LEFT JOIN hosts h ON h.id = j.host_id")
    params: tuple = ()
    if host_id is not None:
        sql += " WHERE j.host_id = ?"
        params = (host_id,)
    return db.query(sql + " ORDER BY j.id DESC LIMIT ?", params + (min(max(limit, 1), 500),))


@app.get("/api/jobs/{job_id}")
async def get_job(job_id: int, user: str = Depends(current_user)):
    job = db.one("SELECT j.*, h.name AS host_name FROM jobs j LEFT JOIN hosts h ON h.id = j.host_id WHERE j.id = ?",
                 (job_id,))
    if not job:
        raise HTTPException(404, "Job not found")
    return job


@app.get("/api/summary")
async def summary(user: str = Depends(current_user)):
    hosts = _all_hosts()

    def rel(h):
        return h["release"]["status"]

    def needs_updates(h):
        return h["pending_count"] > 0 or h["security_count"] > 0

    return {
        "hosts": len(hosts),
        "up_to_date": sum(h["last_status"] == "ok" and not needs_updates(h) and rel(h) != "eol" for h in hosts),
        "needs_updates": sum(needs_updates(h) for h in hosts),
        "pending": sum(h["pending_count"] for h in hosts),
        "security": sum(h["security_count"] for h in hosts),
        "reboot_required": sum(h["reboot_required"] == "yes" for h in hosts),
        "errors": sum(h["last_status"] == "error" for h in hosts),
        "eol": sum(rel(h) == "eol" for h in hosts),
        "eol_soon": sum(rel(h) == "eol_soon" for h in hosts),
        "release_upgrades": sum(bool(h["release"].get("upgrade_to")) for h in hosts),
        "running_jobs": db.one("SELECT COUNT(*) AS n FROM jobs WHERE status IN ('queued', 'running')")["n"],
    }


@app.get("/api/ssh-key")
async def ssh_key(user: str = Depends(current_user)):
    return {"public_key": ssh.public_key()}


@app.get("/")
async def index():
    return FileResponse(STATIC_DIR / "index.html")
