import asyncio
import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from don_patcher import db, jobs, schedules
from don_patcher.main import app

UTC = timezone.utc
H = {"X-Don-Patcher": "1"}


def utc(*args):
    return datetime(*args, tzinfo=UTC)


def test_next_run_daily_and_weekdays():
    # Tue 3 Nov 2026 10:00 UTC (London is on GMT)
    assert schedules.next_run(list(range(7)), "03:00", "Europe/London", utc(2026, 11, 3, 10)) == utc(2026, 11, 4, 3)
    assert schedules.next_run(list(range(7)), "03:00", "Europe/London", utc(2026, 11, 3, 2)) == utc(2026, 11, 3, 3)
    # Weekends only, from a Tuesday -> Saturday
    assert schedules.next_run([5, 6], "01:30", "UTC", utc(2026, 11, 3, 10)) == utc(2026, 11, 7, 1, 30)
    # Same weekday but the time has passed -> next week
    assert schedules.next_run([1], "09:00", "UTC", utc(2026, 11, 3, 10)) == utc(2026, 11, 10, 9)


def test_next_run_follows_local_time_across_clock_change():
    # UK clocks go back on Sun 25 Oct 2026: 03:00 BST is 02:00 UTC, 03:00 GMT is 03:00 UTC.
    assert schedules.next_run(list(range(7)), "03:00", "Europe/London", utc(2026, 10, 23, 12)) == utc(2026, 10, 24, 2)
    assert schedules.next_run(list(range(7)), "03:00", "Europe/London", utc(2026, 10, 25, 1)) == utc(2026, 10, 25, 3)


@pytest.fixture
def hosts():
    db.init()
    ids = [db.execute("INSERT INTO hosts(name, address, group_name) VALUES (?, ?, ?)", (name, addr, group))
           for name, addr, group in [("s-web", "10.1.0.1", "sched-lab"), ("s-db", "10.1.0.2", "sched-lab"),
                                     ("s-game", "10.1.0.3", "sched-games")]]
    yield ids
    db.execute(f"DELETE FROM hosts WHERE id IN ({','.join('?' * len(ids))})", ids)
    db.execute("DELETE FROM schedules")


BASE = {"name": "Nightly", "days": [0, 1, 2, 3, 4, 5, 6], "time": "03:00", "timezone": "Europe/London",
        "target_type": "all", "mode": "security", "reboot": "if_required"}


def test_validate(hosts):
    v = schedules.validate({**BASE, "days": [4, 0, 0]})
    assert v["days"] == "0,4" and v["target_value"] == "" and v["keep_snapshots"] == 2
    assert schedules.validate({**BASE, "target_type": "hosts", "target_value": [hosts[1], hosts[0]]})["target_value"] \
        == f"{hosts[0]},{hosts[1]}"
    for bad, message in [({"days": []}, "day"), ({"time": "25:00"}, "HH:MM"), ({"timezone": "Mars/Base"}, "time zone"),
                         ({"mode": "release"}, "security or all"), ({"target_type": "group", "target_value": "nope"}, "group"),
                         ({"target_type": "hosts", "target_value": [999999]}, "existing host"), ({"name": " "}, "name")]:
        with pytest.raises(ValueError, match=message):
            schedules.validate({**BASE, **bad})


def test_target_hosts(hosts):
    group = schedules.validate({**BASE, "target_type": "group", "target_value": "sched-lab"})
    assert [h["name"] for h in schedules.target_hosts(group)] == ["s-db", "s-web"]
    picked = schedules.validate({**BASE, "target_type": "hosts", "target_value": [hosts[2]]})
    assert [h["name"] for h in schedules.target_hosts(picked)] == ["s-game"]


def test_tick_fires_due_schedules_and_skips_missed(hosts, monkeypatch):
    queued = []
    monkeypatch.setattr(jobs, "enqueue", lambda host_id, kind, **kw: queued.append((host_id, kind, kw)) or len(queued))
    sid = schedules.save(schedules.validate({**BASE, "target_type": "group", "target_value": "sched-lab"}))
    now = datetime.now(UTC)

    db.execute("UPDATE schedules SET next_run = ? WHERE id = ?", (schedules._to_db(now - timedelta(minutes=5)), sid))
    schedules.tick(now)
    assert [(q[1], q[2]["mode"], q[2]["reboot"]) for q in queued] == [("patch", "security", "if_required")] * 2
    params = queued[0][2]["params"]
    assert params["scan_first"] and params["schedule_id"] == sid and not params["snapshot"]
    row = db.one("SELECT * FROM schedules WHERE id = ?", (sid,))
    assert schedules._from_db(row["next_run"]) > now and json.loads(row["last_result"])["jobs"] == [1, 2]

    queued.clear()
    db.execute("UPDATE schedules SET next_run = ? WHERE id = ?", (schedules._to_db(now - timedelta(hours=3)), sid))
    schedules.tick(now)
    assert queued == []  # three hours late: skipped, not run in the middle of the day
    assert json.loads(db.one("SELECT last_result FROM schedules WHERE id = ?", (sid,))["last_result"])["missed"]

    db.execute("UPDATE schedules SET enabled = 0, next_run = ? WHERE id = ?", (schedules._to_db(now - timedelta(minutes=1)), sid))
    schedules.tick(now)
    assert queued == []


def test_scheduled_patch_skips_hosts_with_nothing_to_install(hosts, monkeypatch):
    host_id = hosts[0]

    async def fake_scan(hid, jl):
        db.execute("UPDATE hosts SET os_family = 'apt', pending_count = 3, security_count = 0 WHERE id = ?", (hid,))

    def no_ssh(host):
        raise AssertionError("should not connect")

    monkeypatch.setattr(jobs, "scan_host", fake_scan)
    monkeypatch.setattr(jobs.ssh, "session", no_ssh)
    job_id = db.execute("INSERT INTO jobs(host_id, kind, mode, reboot, status, params) VALUES (?, 'patch', 'security', 'never', 'running', ?)",
                        (host_id, json.dumps({"schedule_id": 1, "scan_first": True})))
    job = db.one("SELECT * FROM jobs WHERE id = ?", (job_id,))
    log = jobs.JobLog(job_id)
    asyncio.run(jobs.patch_host(host_id, job, log))  # 3 updates but none are security -> nothing to do
    assert "Nothing to install" in "".join(log.parts)


def test_is_self(monkeypatch):
    monkeypatch.setattr(jobs, "_LOCAL_ADDRESSES", {"10.0.30.252"})
    assert jobs.is_self({"address": "10.0.30.252"}) and not jobs.is_self({"address": "10.0.30.253"})


def test_schedule_api(hosts, monkeypatch):
    monkeypatch.setattr(jobs, "enqueue", lambda host_id, kind, **kw: 4242)
    with TestClient(app) as client:
        assert client.post("/api/login", json={"username": "admin", "password": "test-password-123"}, headers=H).status_code == 200
        r = client.post("/api/schedules", json={**BASE, "target_type": "group", "target_value": "sched-lab"}, headers=H)
        assert r.status_code == 200, r.text
        s = r.json()
        assert s["days"] == list(range(7)) and s["host_count"] == 2 and s["next_run"]

        r = client.post("/api/schedules", json={**BASE, "time": "3am"}, headers=H)
        assert r.status_code == 400 and "HH:MM" in r.json()["detail"]

        r = client.put(f"/api/schedules/{s['id']}", json={**BASE, "enabled": False, "name": "Paused"}, headers=H)
        assert r.json()["name"] == "Paused" and r.json()["next_run"] is None

        assert client.post(f"/api/schedules/{s['id']}/run", headers=H).json() == {"job_ids": [4242] * 3}
        host = client.get(f"/api/hosts/{hosts[0]}").json()
        assert host["schedules"] == []  # paused schedules aren't listed against hosts

        assert client.delete(f"/api/schedules/{s['id']}", headers=H).status_code == 200
        assert client.get("/api/schedules").json() == []
