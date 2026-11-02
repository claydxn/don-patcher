import asyncio
import json

import pytest

from don_patcher import db, pve

NOW = 1_800_000_000
H = 3600
NODE = "DON-VMH01"


def guest(vmid, name, **extra):
    return {"vmid": vmid, "name": name, "type": "lxc", "node": NODE, "status": "running", "template": False,
            "snapshots": [], "ips": [], **extra}


def backup(vmid, age_hours, **extra):
    return {"volid": f"pbs:backup/ct/{vmid}/{age_hours}", "storage": "pbs", "node": NODE, "shared": True,
            "vmid": vmid, "ctime": NOW - age_hours * H, "size": 1024 ** 3, "format": "pbs-ct", "notes": None,
            "protected": False, "verification": "ok", **extra}


DATA = {
    "ssh_node": NODE,
    "nodes": [NODE],
    "guests": [
        guest(101, "bastion-smp", ips=["10.0.55.2"],
              snapshots=[{"name": "pre", "description": "", "snaptime": NOW - 10 * 86400, "parent": None, "vmstate": False}]),
        guest(102, "web"),
        guest(103, "old"),
        guest(104, "forgotten"),
        guest(105, "corrupt"),
        guest(9000, "tmpl", template=True),
    ],
    "jobs": [{"id": "backup-1", "enabled": True, "schedule": "02:00", "next_run": None, "storage": "pbs",
              "mode": "snapshot", "selection": "All guests except 104", "retention": "keep-daily=7", "comment": None,
              "node": None, "all": True, "exclude": "104", "vmids": None, "pool": None, "prune": {"keep-daily": "7"}}],
    "not_backed_up": [104],
    "storages": [
        {"key": "pbs", "storage": "pbs", "node": NODE, "nodes": [NODE], "type": "pbs", "shared": True,
         "total": 100, "used": 50, "avail": 50, "error": None},
        {"key": f"local@{NODE}", "storage": "local", "node": NODE, "nodes": [NODE], "type": "dir", "shared": False,
         "total": 100, "used": 10, "avail": 90, "error": None},
    ],
    "backups": [backup(101, 12), backup(102, 12), backup(102, 36), backup(103, 72),
                backup(105, 6, verification="failed"), backup(102, 60, volid="pbs:backup/ct/102/locked", protected=True)],
    "tasks": [{"upid": "UPID:DON-VMH01:00001:00002:00003:vzdump::root@pam:", "node": NODE, "starttime": NOW - 2 * H,
               "endtime": NOW - H, "status": "job errors", "vmid": None, "user": "root@pam",
               "covered": [101, 102], "failures": {"101": "unable to create temporary directory"}}],
}


def test_parse_task_log():
    covered, failures = pve.parse_task_log([
        "INFO: starting new backup job: vzdump --all 1 --storage pbs",
        "INFO: Starting Backup of VM 101 (lxc)",
        "ERROR: Backup of VM 101 failed - unable to create temporary directory",
        "INFO: Starting Backup of VM 102 (lxc)",
        "INFO: Finished Backup of VM 102 (00:00:41)",
    ])
    assert covered == [101, 102]
    assert failures == {101: "unable to create temporary directory"}


def test_summarize_statuses():
    data = json.loads(json.dumps(DATA))  # as stored: dict keys become strings
    out = pve.summarize(data, now=NOW)
    status = {g["vmid"]: g["backup_status"] for g in out["guests"]}
    assert status == {101: "failed", 102: "ok", 103: "stale", 104: "never", 105: "verify_failed", 9000: "template"}
    s = out["summary"]
    assert (s["guests"], s["ok"], s["failed"], s["stale"], s["never"], s["verify_failed"]) == (5, 1, 1, 1, 1, 1)
    assert s["unscheduled"] == 1 and s["snapshots"] == 1 and s["old_snapshots"] == 1
    g102 = next(g for g in out["guests"] if g["vmid"] == 102)
    assert g102["backup_count"] == 3 and g102["latest_backup"]["ctime"] == NOW - 12 * H


def test_failure_cleared_by_later_backup():
    data = json.loads(json.dumps(DATA))
    data["backups"].append(backup(101, 0.5))  # succeeded after the failed run
    status = {g["vmid"]: g["backup_status"] for g in pve.summarize(data, now=NOW)["guests"]}
    assert status[101] == "ok"


def test_pvesh_command_quotes_arguments():
    cmd = pve.pvesh_command("create", "/nodes/n/lxc/101/snapshot", snapname="pre", description="it's; rm -rf /")
    assert cmd.startswith("pvesh create /nodes/n/lxc/101/snapshot --snapname pre --description ")
    assert "'it'\"'\"'s; rm -rf /'" in cmd and cmd.endswith("--output-format json")


@pytest.fixture
def pve_host():
    db.init()
    host_id = db.execute("INSERT INTO hosts(name, address, release_product, os_family) VALUES (?, ?, 'proxmox-ve', 'apt')",
                         ("DON-VMH01", "10.0.0.5"))
    db.execute("INSERT INTO pve_inventory(host_id, collected, data) VALUES (?, ?, ?)", (host_id, db.now(), json.dumps(DATA)))
    yield host_id
    db.execute("DELETE FROM hosts WHERE id = ?", (host_id,))


def test_resolve_actions(pve_host):
    p = pve.resolve_action(pve_host, {"action": "backup", "vmid": 102, "storage": "pbs", "mode": "snapshot"})
    assert p == {"action": "backup", "vmid": 102, "node": NODE, "type": "lxc", "name": "web",
                 "storage": "pbs", "storage_type": "pbs", "mode": "snapshot"}
    with pytest.raises(ValueError, match="storage"):
        pve.resolve_action(pve_host, {"action": "backup", "vmid": 102, "storage": "nope"})
    with pytest.raises(ValueError, match="start with a letter"):
        pve.resolve_action(pve_host, {"action": "snapshot", "vmid": 102, "snapname": "1bad name"})
    with pytest.raises(ValueError, match="already exists"):
        pve.resolve_action(pve_host, {"action": "snapshot", "vmid": 101, "snapname": "pre"})
    with pytest.raises(ValueError, match="Type the guest ID"):
        pve.resolve_action(pve_host, {"action": "rollback", "vmid": 101, "snapname": "pre", "confirm": "1"})
    assert pve.resolve_action(pve_host, {"action": "rollback", "vmid": 101, "snapname": "pre", "confirm": "101"})["snapname"] == "pre"
    with pytest.raises(ValueError, match="protected"):
        pve.resolve_action(pve_host, {"action": "delete_backup", "volid": "pbs:backup/ct/102/locked"})
    with pytest.raises(ValueError, match="not found"):
        pve.resolve_action(pve_host, {"action": "delete_backup", "volid": "pbs:backup/ct/999/x"})
    with pytest.raises(ValueError, match="Guest not found"):
        pve.resolve_action(pve_host, {"action": "snapshot", "vmid": 999, "snapname": "ok-name"})


def test_find_guest_by_ip_and_name(pve_host):
    g = pve.find_guest({"name": "Bastion SMP", "address": "10.0.55.2", "release_product": "ubuntu"})
    assert g["vmid"] == 101 and g["pve_host_id"] == pve_host
    assert pve.find_guest({"name": "web", "address": "10.9.9.9", "release_product": "ubuntu"})["vmid"] == 102
    assert pve.find_guest({"name": "elsewhere", "address": "10.9.9.9", "release_product": "ubuntu"}) is None


def test_follow_task_streams_log_and_checks_exit(monkeypatch):
    upid = "UPID:DON-VMH01:0000AB12:0001:6700:vzdump:101:root@pam:"
    statuses = iter([{"status": "running"}, {"status": "stopped", "exitstatus": "OK"}])
    # Status is read before the log on each pass, so the final lines arrive in the pass that sees "stopped".
    logs = iter([[{"n": 1, "t": "INFO: starting"}], [{"n": 2, "t": "INFO: done"}]])

    async def fake_pvesh(conn, user, method, path, **params):
        return next(statuses) if path.endswith("/status") else next(logs)

    monkeypatch.setattr(pve, "pvesh", fake_pvesh)
    real_sleep = asyncio.sleep
    monkeypatch.setattr(pve.asyncio, "sleep", lambda s: real_sleep(0))
    out = []
    asyncio.run(pve.follow_task(None, "root", upid, out.append))
    assert "".join(out) == "INFO: starting\nINFO: done\nProxmox task finished: OK\n"

    statuses = iter([{"status": "stopped", "exitstatus": "command 'vzdump' failed"}])
    logs = iter([[]])
    with pytest.raises(RuntimeError, match="Proxmox task failed"):
        asyncio.run(pve.follow_task(None, "root", upid, out.append))


def test_task_log_rejects_bad_upid():
    with pytest.raises(ValueError):
        asyncio.run(pve.task_log({"username": "root"}, "UPID:x:1:1:1:vzdump:101:root@pam:; reboot"))


def test_collect_against_canned_pvesh(monkeypatch):
    from contextlib import asynccontextmanager

    from don_patcher import ssh

    real_now = int(__import__("time").time())  # failures are only read for recent runs
    failed_upid = "UPID:DON-VMH01:00001:00002:6A0:vzdump::root@pam:"
    responses = {
        "/cluster/resources": [
            {"id": "lxc/101", "vmid": 101, "name": "bastion-smp", "node": NODE, "type": "lxc", "status": "running", "template": 0},
            {"id": "qemu/200", "vmid": 200, "name": "win", "node": NODE, "type": "qemu", "status": "stopped", "template": 0},
            {"id": "storage/DON-VMH01/local", "type": "storage"},
        ],
        "/cluster/backup": [{"id": "backup-1", "schedule": "02:00", "storage": "pbs", "mode": "snapshot", "all": 1,
                             "enabled": 1, "next-run": NOW + H, "prune-backups": {"keep-daily": "7"}, "type": "vzdump"}],
        "/cluster/backup-info/not-backed-up": [{"vmid": 200, "name": "win", "type": "qemu"}],
        "/nodes": [{"node": NODE, "status": "online"}],
        f"/nodes/{NODE}/storage": [
            {"storage": "pbs", "type": "pbs", "active": 1, "shared": 1, "total": 1000, "used": 400, "avail": 600},
            {"storage": "nfs-off", "type": "nfs", "active": 0, "shared": 1},
        ],
        f"/nodes/{NODE}/storage/pbs/content": [
            {"volid": "pbs:backup/ct/101/2026-11-02T02:00:01Z", "vmid": 101, "ctime": real_now - 3 * H, "size": 5,
             "format": "pbs-ct", "verification": {"state": "ok"}},
        ],
        f"/nodes/{NODE}/lxc/101/snapshot": [
            {"name": "pre", "snaptime": NOW - 86400, "description": "before\n", "parent": None},
            {"name": "current", "description": "You are here!", "parent": "pre", "running": 1},
        ],
        f"/nodes/{NODE}/lxc/101/interfaces": [{"name": "lo", "inet": "127.0.0.1/8"}, {"name": "eth0", "inet": "10.0.55.2/24"}],
        f"/nodes/{NODE}/qemu/200/snapshot": [{"name": "current", "description": "You are here!"}],
        f"/nodes/{NODE}/tasks": [
            {"upid": failed_upid, "type": "vzdump", "id": "", "status": "job errors", "starttime": NOW - 2 * H,
             "endtime": real_now - H, "user": "root@pam"},
        ],
        f"/nodes/{NODE}/tasks/{failed_upid}/log": [
            {"n": 1, "t": "INFO: Starting Backup of VM 101 (lxc)"},
            {"n": 2, "t": "ERROR: Backup of VM 101 failed - no space left on device"},
        ],
    }

    @asynccontextmanager
    async def fake_session(host):
        yield None

    async def fake_run(conn, cmd, **kw):
        if cmd == "hostname":
            return 0, NODE + "\n", ""
        path = cmd.split()[2]
        if path not in responses:
            return 2, "", f"no such path {path}"
        return 0, json.dumps(responses[path]), ""

    monkeypatch.setattr(ssh, "session", fake_session)
    monkeypatch.setattr(ssh, "run", fake_run)
    data = asyncio.run(pve.collect({"username": "root"}))

    assert data["ssh_node"] == NODE and data["nodes"] == [NODE]
    assert [g["vmid"] for g in data["guests"]] == [101, 200]
    ct = data["guests"][0]
    assert ct["ips"] == ["10.0.55.2"] and [s["name"] for s in ct["snapshots"]] == ["pre"]
    assert ct["snapshots"][0]["description"] == "before"
    assert [s["storage"] for s in data["storages"]] == ["pbs"]  # inactive storage skipped
    assert data["backups"][0]["verification"] == "ok" and data["backups"][0]["shared"] is True
    assert data["jobs"][0]["selection"] == "All guests" and data["jobs"][0]["retention"] == "keep-daily=7"
    assert data["jobs"][0]["all"] is True and data["jobs"][0]["prune"] == {"keep-daily": "7"}
    assert data["not_backed_up"] == [200]
    assert data["tasks"][0]["failures"] == {101: "no space left on device"}
    out = pve.summarize(json.loads(json.dumps(data)), now=real_now)
    status = {g["vmid"]: g["backup_status"] for g in out["guests"]}
    assert status == {101: "failed", 200: "never"}  # the run after the newest backup failed


@pytest.mark.parametrize("schedule,hours", [
    ("02:00", 24), ("daily", 24), ("weekly", 168), ("sun 03:00", 168), ("mon..fri 02:00", 72),
    ("sat,sun 01:00", 144), ("mon,wed,fri 22:30", 72), ("*/6:00", 6), ("2,14:00", 12), ("8..18:00", 14),
    ("*-*-01 02:00", 744), ("hourly", 1), ("", None), ("someday", None),
])
def test_schedule_interval(schedule, hours):
    assert pve.schedule_interval_hours(schedule) == hours


def test_retention_interval():
    assert pve.retention_interval_hours({"keep-daily": "7", "keep-weekly": "4"}) == 24
    assert pve.retention_interval_hours({"keep-weekly": "4", "keep-monthly": "6"}) == 168
    assert pve.retention_interval_hours({"keep-last": "3"}) is None
    assert pve.retention_interval_hours({"keep-daily": "0", "keep-monthly": "2"}) == 744


def test_job_covers():
    g = {"vmid": 101, "node": NODE, "pool": "games"}
    assert pve.job_covers({"all": True, "exclude": "102, 103"}, g)
    assert not pve.job_covers({"all": True, "exclude": "101"}, g)
    assert pve.job_covers({"vmids": "100,101"}, g) and not pve.job_covers({"vmids": "1010"}, g)
    assert pve.job_covers({"pool": "games"}, g) and not pve.job_covers({"pool": "web"}, g)
    assert not pve.job_covers({"all": True, "node": "other-node"}, g)


def job(id, schedule, selection, enabled=True, prune=None):
    return {"id": id, "enabled": enabled, "schedule": schedule, "retention": "", "node": None,
            "all": False, "exclude": None, "pool": None, "vmids": selection, "prune": prune or {}}


def status_of(data, vmid):
    g = next(g for g in pve.summarize(json.loads(json.dumps(data)), now=NOW)["guests"] if g["vmid"] == vmid)
    return g["backup_status"], g


def test_stale_threshold_follows_the_guests_job():
    data = json.loads(json.dumps(DATA))
    data["jobs"] = [job("daily", "02:00", "102"), job("weekly", "sun 03:00", "103"),
                    job("off", "02:00", "105", enabled=False), job("odd", "someday", "101", prune={"keep-weekly": "4"})]
    data["backups"] = [backup(102, 40), backup(103, 5 * 24), backup(105, 400), backup(101, 6 * 24)]
    data["tasks"] = []

    status, g = status_of(data, 102)  # daily job: 40h > 36h
    assert status == "stale" and g["cadence"]["hours"] == 24 and g["stale_after_hours"] == 36

    status, g = status_of(data, 103)  # weekly job: 5 days old is fine
    assert status == "ok" and g["cadence"]["hours"] == 168 and g["stale_after_hours"] == 210

    status, g = status_of(data, 105)  # only a disabled job: backups kept on purpose
    assert status == "unscheduled" and g["in_job"] is False

    status, g = status_of(data, 101)  # unparseable schedule falls back to retention (weekly)
    assert status == "ok" and g["cadence"]["source"].startswith("retention")

    s = pve.summarize(json.loads(json.dumps(data)), now=NOW)["summary"]
    assert s["stale"] == 1 and s["ok"] == 2 and s["unscheduled"] == 2  # 104 and 105 aren't in an enabled job


def test_most_frequent_covering_job_wins():
    data = json.loads(json.dumps(DATA))
    data["jobs"] = [job("weekly", "sun 03:00", "102"), job("daily", "02:00", "102")]
    data["backups"], data["tasks"] = [backup(102, 3 * 24)], []
    status, g = status_of(data, 102)
    assert status == "stale" and g["cadence"]["job"] == "daily" and g["covering_jobs"] == ["weekly", "daily"]


def test_inventory_cached_before_upgrade_uses_default_threshold():
    data = json.loads(json.dumps(DATA))
    data["jobs"] = [{"id": "backup-1", "enabled": True, "schedule": "02:00", "selection": "All guests"}]  # old format
    status, g = status_of(data, 103)
    assert status == "stale" and g["cadence"] is None and g["in_job"] is True  # falls back to PVE's not-backed-up list
