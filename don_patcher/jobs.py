"""Background jobs: scanning hosts and applying patches over SSH."""

import asyncio
import json
import logging
import socket
import subprocess
import time
from datetime import datetime, timedelta, timezone

from . import config, cves, db, distros, pve, releases, ssh

log = logging.getLogger("don_patcher.jobs")

MAX_OUTPUT = 1_000_000
AUTO_SNAPSHOT_PREFIX = "auto-patch-"

_host_locks: dict[int, asyncio.Lock] = {}
_semaphore: asyncio.Semaphore | None = None
_tasks: set[asyncio.Task] = set()


def init() -> None:
    global _semaphore
    _semaphore = asyncio.Semaphore(config.MAX_PARALLEL)
    db.execute(
        "UPDATE jobs SET status = 'failed', finished = ?, output = output || ? "
        "WHERE status IN ('queued', 'running')",
        (db.now(), "\n[interrupted: don-patcher restarted]\n"),
    )


class JobLog:
    """Collects job output and periodically persists it so the UI can follow along."""

    def __init__(self, job_id: int):
        self.job_id = job_id
        self.parts: list[str] = []
        self._last_flush = 0.0

    def write(self, text: str) -> None:
        self.parts.append(text)
        if time.monotonic() - self._last_flush > 1.0:
            self.flush()

    def flush(self) -> None:
        text = "".join(self.parts)
        if len(text) > MAX_OUTPUT:
            text = "[... output truncated ...]\n" + text[-MAX_OUTPUT:]
            self.parts = [text]
        db.execute("UPDATE jobs SET output = ? WHERE id = ?", (text, self.job_id))
        self._last_flush = time.monotonic()


def enqueue(host_id: int, kind: str, *, mode: str | None = None, packages: list[str] | None = None,
            reboot: str = "never", user: str | None = None, params: dict | None = None) -> int:
    if kind == "scan":
        existing = db.one("SELECT id FROM jobs WHERE host_id = ? AND kind = 'scan' AND status IN ('queued', 'running')",
                          (host_id,))
        if existing:
            return existing["id"]
    job_id = db.execute(
        "INSERT INTO jobs(host_id, kind, mode, packages, reboot, status, created_by, params) "
        "VALUES (?, ?, ?, ?, ?, 'queued', ?, ?)",
        (host_id, kind, mode, json.dumps(packages or []), reboot, user, json.dumps(params) if params else None),
    )
    task = asyncio.create_task(_run(job_id))
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)
    return job_id


async def _run(job_id: int) -> None:
    job = db.one("SELECT * FROM jobs WHERE id = ?", (job_id,))
    # Proxmox actions only go through its API, so they queue separately from patching that host.
    lock_key = -job["host_id"] if job["kind"] == "pve" else job["host_id"]
    lock = _host_locks.setdefault(lock_key, asyncio.Lock())
    # Take the per-host lock first so queued work for a busy host doesn't hold a parallelism slot.
    async with lock, _semaphore:
        db.execute("UPDATE jobs SET status = 'running', started = ? WHERE id = ?", (db.now(), job_id))
        jl = JobLog(job_id)
        status = "failed"
        try:
            if job["kind"] == "scan":
                await scan_host(job["host_id"], jl)
            elif job["kind"] == "release_upgrade":
                await release_upgrade_host(job["host_id"], job, jl)
            elif job["kind"] == "pve":
                await pve_action(job["host_id"], job, jl)
            else:
                await patch_host(job["host_id"], job, jl)
            status = "success"
        except asyncio.CancelledError:
            jl.write("\n[cancelled]\n")
            raise
        except Exception as exc:
            if not isinstance(exc, (ssh.SSHError, distros.UnsupportedOS, pve.PVEError, RuntimeError, ValueError)):
                log.exception("Job %s failed", job_id)
            jl.write(f"\nERROR: {exc}\n")
        finally:
            jl.flush()
            db.execute("UPDATE jobs SET status = ?, finished = ? WHERE id = ?", (status, db.now(), job_id))


def _get_host(host_id: int) -> dict:
    host = db.one("SELECT * FROM hosts WHERE id = ?", (host_id,))
    if not host:
        raise ValueError("Host no longer exists")
    return host


async def scan_host(host_id: int, jl: JobLog) -> None:
    host = _get_host(host_id)
    db.execute("UPDATE hosts SET last_attempt = ? WHERE id = ?", (db.now(), host_id))
    try:
        jl.write(f"Connecting to {host['username']}@{host['address']}:{host['port']}...\n")
        async with ssh.session(host) as conn:
            run = dict(root=True, user=host["username"], timeout=config.SCAN_TIMEOUT)
            _, out, _ = await ssh.run(conn, distros.OS_PROBE, root=False, user=host["username"], timeout=60)
            info = distros.parse_probe(out)
            family = distros.detect_family(info["os_id"], info["id_like"])
            adapter = distros.adapter_for(family, info["os_id"])
            jl.write(f"Detected {info['os_name']} (kernel {info['kernel']}, {family})\n")

            jl.write("Refreshing package metadata and checking for updates...\n")
            code, out, err = await ssh.run(conn, adapter.scan_script(), **run)
            if code != 0:
                raise RuntimeError(ssh.sudo_hint(err) or f"Update check failed (exit {code}): {(err or out)[-800:].strip()}")
            warnings = [line.removeprefix("WARNING: ") for line in err.splitlines() if line.startswith("WARNING")]
            for warning in warnings:
                jl.write(f"WARNING: {warning}\n")
            updates = adapter.parse_scan(out)

            _, out, err = await ssh.run(conn, adapter.reboot_script(), **run)
            lines = out.strip().splitlines()
            reboot = lines[-1] if lines and lines[-1] in ("yes", "no", "unknown") else "unknown"

            # Package inventory for vulnerability tracking; a failure here must not fail the scan.
            packages = []
            try:
                _, out, _ = await ssh.run(conn, adapter.inventory_script(), root=False, user=host["username"], timeout=120)
                packages = adapter.parse_inventory(out)
            except Exception as exc:
                jl.write(f"WARNING: could not list installed packages for CVE tracking: {exc}\n")
    except Exception as exc:
        db.execute("UPDATE hosts SET last_status = 'error', last_error = ? WHERE id = ?", (str(exc), host_id))
        raise

    security = sum(u["security"] for u in updates)
    product = releases.PRODUCTS.get(info["release_product"])
    await releases.refresh([product])
    with db.transaction() as conn:
        conn.execute("DELETE FROM updates WHERE host_id = ?", (host_id,))
        conn.executemany(
            "INSERT INTO updates(host_id, kind, package, arch, current_version, new_version, repo, security, advisory) "
            "VALUES (:host_id, :kind, :package, :arch, :current_version, :new_version, :repo, :security, :advisory)",
            [{**u, "host_id": host_id} for u in updates],
        )
        conn.execute(
            "UPDATE hosts SET os_family = ?, os_id = ?, os_name = ?, os_version = ?, kernel = ?, arch = ?, "
            "uptime_seconds = ?, reboot_required = ?, pending_count = ?, security_count = ?, last_scan = ?, "
            "last_status = 'ok', last_error = NULL, last_warning = ?, virt = ?, release_product = ?, "
            "release_version = ? WHERE id = ?",
            (family, info["os_id"], info["os_name"], info["os_version"], info["kernel"], info["arch"],
             info["uptime_seconds"], reboot, sum(1 for u in updates if u["kind"] == "package"), security,
             db.now(), "\n".join(warnings) or None, info["virt"], product, info["release_version"], host_id),
        )
    jl.write(f"Found {len(updates)} pending update(s), {security} security. Reboot required: {reboot}.\n")
    rel = releases.status_for(db.one("SELECT * FROM hosts WHERE id = ?", (host_id,)))
    if rel["status"] == "eol":
        jl.write(f"WARNING: {info['os_name']} is end of life ({rel['eol'] or 'date unknown'}) and no longer receives "
                 f"security updates. Newest release: {rel['newest']}.\n")
    elif rel.get("upgrade_to"):
        jl.write(f"Release {rel['upgrade_to']} is available (current: {rel['cycle']}).\n")
    if product == "proxmox-ve":
        pve.refresh_soon(host_id)
    if packages:
        cves.store_inventory(db.one("SELECT * FROM hosts WHERE id = ?", (host_id,)), packages)
        if config.CVE_ENABLED:
            cves.assess_soon(host_id)
            jl.write(f"Recorded {len(packages)} packages; checking them for known vulnerabilities in the background.\n")


def _local_addresses() -> set[str]:
    global _LOCAL_ADDRESSES
    if _LOCAL_ADDRESSES is None:
        addresses = {"127.0.0.1", "::1", "localhost", socket.gethostname()}
        try:
            out = subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=5).stdout
            addresses.update(out.split())
        except (OSError, subprocess.SubprocessError):
            pass
        _LOCAL_ADDRESSES = addresses
    return _LOCAL_ADDRESSES


_LOCAL_ADDRESSES: set[str] | None = None


def is_self(host: dict) -> bool:
    """Whether a managed host is the machine don-patcher itself runs on."""
    return host["address"] in _local_addresses()


async def _auto_snapshot(host: dict, keep: int, jl: JobLog) -> None:
    """Snapshot the host's Proxmox guest, then prune older automatic snapshots to `keep`."""
    guest = pve.find_guest(host)
    if not guest:
        jl.write("Not matched to a Proxmox guest; no snapshot taken.\n")
        return
    pve_host = _get_host(guest["pve_host_id"])
    ref = {"node": guest["node"], "type": guest["type"], "vmid": guest["vmid"], "name": guest["name"]}
    snapname = f"{AUTO_SNAPSHOT_PREFIX}{datetime.now(timezone.utc):%Y%m%d-%H%M}"
    jl.write(f"Taking Proxmox snapshot {snapname} of {guest['name']} on {pve_host['name']}...\n")
    await pve.run_action(pve_host, {**ref, "action": "snapshot", "snapname": snapname,
                                    "description": "don-patcher: before automatic patching"}, jl.write)
    older = sorted((s for s in guest["snapshots"] if s["name"].startswith(AUTO_SNAPSHOT_PREFIX) and s["name"] != snapname),
                   key=lambda s: s.get("snaptime") or 0)
    for snap in older[:max(0, len(older) - (keep - 1))]:
        try:
            await pve.run_action(pve_host, {**ref, "action": "delete_snapshot", "snapname": snap["name"]}, jl.write)
        except Exception as exc:
            jl.write(f"WARNING: could not remove old snapshot {snap['name']}: {exc}\n")
    pve.refresh_soon(pve_host["id"])
    jl.write("-" * 60 + "\n")


async def patch_host(host_id: int, job: dict, jl: JobLog) -> None:
    params = json.loads(job.get("params") or "{}")
    # Scheduled runs and automatic CVE fixes happen with nobody watching.
    scheduled = bool(params.get("schedule_id") or params.get("auto"))
    if params.get("scan_first"):
        jl.write("Checking for updates before patching...\n")
        await scan_host(host_id, jl)
        host = _get_host(host_id)
        nothing = host["security_count"] == 0 if job["mode"] == "security" else \
            host["pending_count"] == 0 and host["security_count"] == 0
        if nothing:
            jl.write("Nothing to install; skipping this host.\n")
            return
        jl.write("-" * 60 + "\n")
    host = _get_host(host_id)
    if not host["os_family"]:
        raise RuntimeError("Host has not been scanned successfully yet; run a scan first")
    if params.get("snapshot"):
        await _auto_snapshot(host, int(params.get("keep_snapshots") or 2), jl)
    adapter = distros.adapter_for(host["os_family"], host["os_id"] or "")
    mode = job["mode"]
    selected = json.loads(job["packages"] or "[]")
    packages: list[str] = []
    patches: list[str] = []

    if mode == "security" and adapter.family == "apt":
        # apt has no native security-only switch; upgrade exactly the packages the last scan flagged.
        packages = [r["package"] for r in db.query(
            "SELECT package FROM updates WHERE host_id = ? AND security = 1 AND kind = 'package'", (host_id,))]
        if not packages:
            jl.write("No security updates pending according to the last scan.\n")
            return
    elif mode == "packages":
        kinds = {r["package"]: r["kind"] for r in db.query("SELECT package, kind FROM updates WHERE host_id = ?", (host_id,))}
        packages = [p for p in selected if kinds.get(p, "package") == "package"]
        patches = [p for p in selected if kinds.get(p) == "patch"]
        if not packages and not patches:
            raise ValueError("No packages selected")
    elif mode == "cve":
        packages = selected
        if not packages:
            raise ValueError("No packages to fix")
    distros.validate_names(packages + patches)

    if mode == "cve":
        script = adapter.fix_script(packages)
        label = f"the fix for {params.get('cve')} ({', '.join(packages)})"
    else:
        script = adapter.patch_script(mode, packages, patches)
        label = {"all": "all updates", "security": "security updates", "packages": f"{len(selected)} selected item(s)"}[mode]
    jl.write(f"Applying {label} on {host['name']} ({host['os_name']})\n" + "-" * 60 + "\n")

    async with ssh.session(host) as conn:
        run = dict(root=True, user=host["username"])
        code, out, _ = await ssh.run(conn, script, timeout=config.PATCH_TIMEOUT, on_output=jl.write, **run)
        if code != 0:
            raise RuntimeError(ssh.sudo_hint(out) or f"Package manager exited with code {code}")
        jl.write("-" * 60 + "\nPatching completed successfully.\n")

        reboot = job["reboot"]
        if scheduled and reboot != "never":
            if pve.is_pve(host):
                jl.write("Proxmox VE node: automatic patching never reboots it, as that would stop all its guests. "
                         "Reboot it manually when convenient.\n")
                reboot = "never"
            elif is_self(host):
                jl.write("This is the host don-patcher runs on, so it won't reboot itself automatically. "
                         "Reboot it manually when convenient.\n")
                reboot = "never"
        do_reboot = reboot == "always"
        if reboot == "if_required":
            _, out, _ = await ssh.run(conn, adapter.reboot_script(), timeout=120, **run)
            needed = out.strip().splitlines()[-1:] == ["yes"]
            jl.write(f"Reboot required: {'yes' if needed else 'no'}\n")
            do_reboot = needed
        if do_reboot:
            jl.write("Rebooting host...\n")
            await ssh.run(conn, distros.REBOOT_SCRIPT, timeout=60, **run)

    if do_reboot:
        await _wait_for_host(host, jl)
    jl.write("Re-scanning host...\n")
    await scan_host(host_id, jl)
    if mode == "cve":
        await _report_cve_fix(host_id, params.get("cve"), jl)


async def _report_cve_fix(host_id: int, key: str | None, jl: JobLog) -> None:
    jl.write("Re-checking vulnerabilities...\n")
    await cves.assess(host_id)
    still = next((g for g in cves.grouped("live", host_id) if g["key"] == key), None)
    if still is None:
        jl.write(f"{key} is resolved on this host.\n")
        return
    pending = ", ".join(f"{h['package']} {h['installed']} (fixed in {h['fixed'] or 'no release yet'})" for h in still["hosts"])
    jl.write(f"{key} is still present: {pending}.\nThe fixed version isn't available from this host's package "
             "repositories yet. On Ubuntu it may only be in Ubuntu Pro (ESM); otherwise try again once the "
             "update reaches the mirrors.\n")


async def release_upgrade_host(host_id: int, job: dict, jl: JobLog) -> None:
    host = _get_host(host_id)
    plan = releases.upgrade_plan(host)
    if not plan["available"]:
        raise RuntimeError(plan["reason"])
    if plan["target"] != job["mode"]:
        raise RuntimeError(f"The upgrade target changed from {job['mode']} to {plan['target']}; start the upgrade again")
    adapter = distros.adapter_for(host["os_family"], host["os_id"] or "")
    script, required_reboot = adapter.release_upgrade_script(plan)
    snapshot = json.loads(job["params"] or "{}").get("snapshot")

    jl.write(f"Release upgrade of {host['name']}: {host['os_name']} -> {plan['target']}\n"
             "This is a major upgrade. If it fails part-way, use your snapshot or backup to recover.\n"
             + "-" * 60 + "\n")
    if snapshot:
        pve_host = _get_host(snapshot["pve_host_id"])
        jl.write(f"Taking a Proxmox snapshot on {pve_host['name']} before upgrading...\n")
        await pve.run_action(pve_host, snapshot, jl.write)
        pve.refresh_soon(pve_host["id"])
        jl.write("-" * 60 + "\n")
    async with ssh.session(host) as conn:
        run = dict(root=True, user=host["username"])
        code, out, _ = await ssh.run(conn, script, timeout=config.RELEASE_UPGRADE_TIMEOUT, on_output=jl.write, **run)
        if code != 0:
            raise RuntimeError(ssh.sudo_hint(out) or f"Release upgrade exited with code {code}")
        jl.write("-" * 60 + "\n")
        reboot_script = required_reboot or (distros.REBOOT_SCRIPT if job["reboot"] == "always" else None)
        if reboot_script:
            jl.write("Rebooting host to complete the upgrade...\n")
            await ssh.run(conn, reboot_script, timeout=60, **run)
        else:
            jl.write("Upgrade finished. Reboot the host soon to load the new release's kernel and services.\n")

    if reboot_script:
        await _wait_for_host(host, jl, config.RELEASE_UPGRADE_REBOOT_WAIT)
    jl.write("Re-scanning host...\n")
    await scan_host(host_id, jl)


async def pve_action(host_id: int, job: dict, jl: JobLog) -> None:
    host = _get_host(host_id)
    try:
        await pve.run_action(host, json.loads(job["params"]), jl.write)
    except Exception:
        pve.refresh_soon(host_id)
        raise
    jl.write("Refreshing Proxmox data...\n")
    await pve.refresh(host_id)


async def _wait_for_host(host: dict, jl: JobLog, timeout: float = config.REBOOT_WAIT_TIMEOUT) -> None:
    await asyncio.sleep(20)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            async with ssh.session(host):
                jl.write("Host is back online.\n")
                return
        except ssh.SSHError:
            await asyncio.sleep(10)
    raise RuntimeError(f"Host did not come back within {int(timeout)}s after reboot")


async def auto_fix_exploited() -> list[int]:
    """Queue fixes for actively exploited CVEs (CISA KEV) wherever a fixed package is available."""
    settings = cves.auto_fix_settings()
    if not settings["enabled"] or not config.CVE_ENABLED:
        return []
    queued = []
    for host_id, key, packages in await asyncio.to_thread(cves.auto_fix_targets):
        host = db.one("SELECT id, name, os_family FROM hosts WHERE id = ?", (host_id,))
        if not host or not host["os_family"]:
            continue
        log.info("Auto-fixing exploited %s on %s (%s)", key, host["name"], ", ".join(packages))
        queued.append(enqueue(host_id, "patch", mode="cve", packages=packages, reboot=settings["reboot"], user="auto-fix",
                              params={"cve": key, "auto": True, "snapshot": settings["snapshot"],
                                      "keep_snapshots": settings["keep_snapshots"]}))
    return queued


async def scheduler() -> None:
    """Periodically queue scans for hosts that are due, and prune old job history."""
    while True:
        try:
            if config.SCAN_INTERVAL_HOURS > 0:
                cutoff = (datetime.now(timezone.utc) - timedelta(hours=config.SCAN_INTERVAL_HOURS)).strftime("%Y-%m-%d %H:%M:%S")
                for row in db.query("SELECT id FROM hosts WHERE last_attempt IS NULL OR last_attempt < ?", (cutoff,)):
                    enqueue(row["id"], "scan", user="scheduler")
            await releases.refresh(releases.product_for(h)[0] for h in db.query("SELECT * FROM hosts"))
            await pve.refresh_due()
            await cves.assess_due()
            await auto_fix_exploited()
            retention = (datetime.now(timezone.utc) - timedelta(days=config.JOB_RETENTION_DAYS)).strftime("%Y-%m-%d %H:%M:%S")
            db.execute("DELETE FROM jobs WHERE created < ? AND status NOT IN ('queued', 'running')", (retention,))
        except Exception:
            log.exception("Scheduler iteration failed")
        await asyncio.sleep(300)
