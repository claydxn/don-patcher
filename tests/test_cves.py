import asyncio
import json
import shutil
import subprocess

import pytest
from fastapi.testclient import TestClient

from don_patcher import cves, db
from don_patcher.main import app

ECO = "Ubuntu:24.04:LTS"
H = {"X-Don-Patcher": "1"}


@pytest.mark.parametrize("vector,score", [
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.1),   # regreSSHion
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
    ("CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ("garbage", None),
])
def test_cvss3_score(vector, score):
    assert cves.cvss3_score(vector) == score


@pytest.mark.parametrize("host,eco", [
    ({"os_id": "ubuntu", "os_version": "24.04"}, "Ubuntu:24.04:LTS"),
    ({"os_id": "ubuntu", "os_version": "25.04"}, "Ubuntu:25.04"),
    ({"os_id": "debian", "os_version": "12"}, "Debian:12"),
    ({"os_id": "rocky", "os_version": "9.4"}, "Rocky Linux:9"),
    ({"os_id": "almalinux", "os_version": "9.6"}, "AlmaLinux:9"),
    ({"os_id": "opensuse-leap", "os_version": "15.6"}, "openSUSE:Leap 15.6"),
    ({"os_id": "opensuse-tumbleweed", "os_version": "20261101"}, "openSUSE:Tumbleweed"),
    ({"os_id": "fedora", "os_version": "43"}, None),
])
def test_ecosystem_for(host, eco):
    assert cves.ecosystem_for(host)[0] == eco
    assert "Proxmox" in cves.ecosystem_for({"os_id": "debian", "os_version": "12", "release_product": "proxmox-ve"})[1]


def osv(id, *, upstream=None, severity=None, summary="", fixed=None, eco=ECO, name="openssh", urgency=None, related=None):
    events = [{"introduced": "0"}] + ([{"fixed": fixed}] if fixed else [])
    return {"id": id, "upstream": upstream or [], "related": related or [], "severity": severity or [], "summary": summary,
            "details": f"Details of {id}. More text.", "published": "2026-01-01T00:00:00Z", "modified": "2026-01-02T00:00:00Z",
            "references": [{"url": f"https://example.org/{id}"}],
            "affected": [{"package": {"ecosystem": eco, "name": name}, "ranges": [{"type": "ECOSYSTEM", "events": events}],
                          **({"ecosystem_specific": {"urgency": urgency}} if urgency else {})}]}


def test_severity_rules():
    crit = cves.trim(osv("UBUNTU-CVE-1", upstream=["CVE-2026-1"], severity=[
        {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}, {"type": "Ubuntu", "score": "high"}]))
    assert crit["cves"] == ["CVE-2026-1"] and crit["score"] == 9.8 and cves.severity_for(crit, ECO, "openssh") == "critical"
    negligible = cves.trim(osv("UBUNTU-CVE-2", severity=[
        {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}, {"type": "Ubuntu", "score": "negligible"}]))
    assert cves.severity_for(negligible, ECO, "openssh") == "negligible"  # distro triage beats raw CVSS
    debian = cves.trim(osv("DEBIAN-CVE-3", eco="Debian:12", urgency="unimportant"))
    assert cves.severity_for(debian, "Debian:12", "openssh") == "negligible"
    rhel = cves.trim(osv("ALSA-2026:1", summary="Important: openssh security update", eco="AlmaLinux:9"))
    assert cves.severity_for(rhel, "AlmaLinux:9", "openssh") == "high"
    assert cves.severity_for(cves.trim(osv("X-4")), ECO, "openssh") == "unknown"


class FakeOSV:
    """Stands in for api.osv.dev: package versions map to advisory ids."""

    def __init__(self, records, affects, covered=True):
        self.records = {r["id"]: r for r in records}
        self.affects = affects  # (name, version) -> [ids]
        self.covered = covered
        self.calls = []

    def __call__(self, method, url, body=None, timeout=60):
        self.calls.append(url)
        if url.endswith("/querybatch"):
            results = []
            for q in body["queries"]:
                if q["version"] == "0":
                    results.append({"vulns": [{"id": "PROBE"}]} if self.covered else {})
                else:
                    ids = self.affects.get((q["package"]["name"], q["version"]), [])
                    results.append({"vulns": [{"id": i, "modified": self.records[i]["modified"]} for i in ids]})
            return {"results": results}
        if url.endswith("known_exploited_vulnerabilities.json"):
            return {"vulnerabilities": [{"cveID": "CVE-2026-1", "dateAdded": "2026-02-01", "knownRansomwareCampaignUse": "Known"}]}
        vid = url.rsplit("/", 1)[1]
        if vid in self.records:
            return self.records[vid]
        import urllib.error
        raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)


@pytest.fixture
def ubuntu_host(monkeypatch):
    db.init()
    host_id = db.execute("INSERT INTO hosts(name, address, os_id, os_version, os_name) VALUES "
                         "('cve-host', '192.0.2.10', 'ubuntu', '24.04', 'Ubuntu 24.04.3 LTS')")
    monkeypatch.setattr(cves, "_kev", {})
    monkeypatch.setattr(cves, "_kev_loaded", 0.0)
    # The app's scheduler would otherwise auto-fix the exploited test CVE as soon as a TestClient starts.
    db.set_setting("auto_fix", {"enabled": False})
    yield host_id
    db.execute("DELETE FROM hosts WHERE id = ?", (host_id,))
    db.execute("DELETE FROM vulns")
    db.execute("DELETE FROM settings")


RECORDS = [
    osv("UBUNTU-CVE-2026-1", upstream=["CVE-2026-1"], fixed="1:9.6p1-3ubuntu13.9",
        severity=[{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]),
    osv("USN-9999-1", related=["CVE-2026-1"], fixed="1:9.6p1-3ubuntu13.9"),
    osv("UBUNTU-CVE-2026-2", upstream=["CVE-2026-2"], name="openssl",
        severity=[{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"}]),
    osv("UBUNTU-CVE-2026-3", upstream=["CVE-2026-3"], name="openssl", severity=[{"type": "Ubuntu", "score": "negligible"}]),
]


def test_assess_records_findings_and_history(ubuntu_host, monkeypatch):
    fake = FakeOSV(RECORDS, {("openssh", "1:9.6p1-3ubuntu13"): ["UBUNTU-CVE-2026-1", "USN-9999-1"],
                             ("openssl", "3.0.13-0ubuntu3"): ["UBUNTU-CVE-2026-2", "UBUNTU-CVE-2026-3"]})
    monkeypatch.setattr(cves, "_http", fake)
    host = db.one("SELECT * FROM hosts WHERE id = ?", (ubuntu_host,))
    cves.store_inventory(host, [("openssh", "1:9.6p1-3ubuntu13"), ("openssl", "3.0.13-0ubuntu3")])
    asyncio.run(cves.assess(ubuntu_host))

    inv = db.one("SELECT * FROM host_inventory WHERE host_id = ?", (ubuntu_host,))
    assert inv["ecosystem"] == ECO and inv["coverage"] == "ok"
    live = cves.report("live", host_id=ubuntu_host, min_severity="negligible")["items"]
    assert [g["key"] for g in live] == ["CVE-2026-1", "CVE-2026-2", "CVE-2026-3"]  # exploited + critical first
    top = live[0]
    assert top["kev"]["ransomware"] and top["severity"] == "critical" and top["score"] == 9.8
    assert len(top["hosts"]) == 1 and sorted(top["hosts"][0]["advisories"]) == ["UBUNTU-CVE-2026-1", "USN-9999-1"]
    assert top["hosts"][0]["fixed"] == "1:9.6p1-3ubuntu13.9" and top["fix_available"]
    assert not live[1]["fix_available"] and live[1]["severity"] == "low"
    assert [g["key"] for g in cves.report("live", host_id=ubuntu_host)["items"]] == ["CVE-2026-1", "CVE-2026-2"]
    assert [g["key"] for g in cves.report("live", host_id=ubuntu_host, fixable=True)["items"]] == ["CVE-2026-1"]
    assert [g["key"] for g in cves.report("live", host_id=ubuntu_host, kev=True)["items"]] == ["CVE-2026-1"]

    # openssh gets patched: its CVE moves to resolved, the openssl ones stay live.
    cves.store_inventory(host, [("openssh", "1:9.6p1-3ubuntu13.9"), ("openssl", "3.0.13-0ubuntu3")])
    asyncio.run(cves.assess(ubuntu_host))
    assert [g["key"] for g in cves.report("live", host_id=ubuntu_host, min_severity="negligible")["items"]] == ["CVE-2026-2", "CVE-2026-3"]
    resolved = cves.report("resolved", host_id=ubuntu_host)["items"]
    assert [g["key"] for g in resolved] == ["CVE-2026-1"] and resolved[0]["resolved"]
    detail = cves.detail("CVE-2026-1")
    assert detail["hosts"][0]["resolved"] and detail["records"]

    # Records already cached aren't downloaded again.
    fetches = [c for c in fake.calls if "/vulns/" in c]
    assert len(fetches) == len(set(fetches))


def test_uncovered_release_is_reported(ubuntu_host, monkeypatch):
    monkeypatch.setattr(cves, "_http", FakeOSV([], {}, covered=False))
    db.execute("UPDATE hosts SET os_version = '25.04' WHERE id = ?", (ubuntu_host,))
    cves.store_inventory(db.one("SELECT * FROM hosts WHERE id = ?", (ubuntu_host,)), [("openssh", "1:9.9p1-3ubuntu3")])
    asyncio.run(cves.assess(ubuntu_host))
    inv = db.one("SELECT * FROM host_inventory WHERE host_id = ?", (ubuntu_host,))
    assert inv["coverage"] == "none" and "Ubuntu:25.04" in inv["note"]


def test_fetches_in_chunks_one_host_at_a_time(ubuntu_host, monkeypatch):
    # Debian-style records carry no CVSS: they borrow it from the upstream CVE record.
    records = [osv(f"UBUNTU-CVE-2026-{i}", upstream=[f"CVE-2026-{i}"]) for i in range(1, 6)]
    records += [osv(f"CVE-2026-{i}", summary="upstream", severity=[
        {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"}]) for i in range(1, 6)]
    fake = FakeOSV(records, {("openssh", "1:9.6p1-3ubuntu13"): [f"UBUNTU-CVE-2026-{i}" for i in range(1, 6)]})
    monkeypatch.setattr(cves, "_http", fake)
    monkeypatch.setattr(cves, "FETCH_CHUNK", 2)
    other = db.execute("INSERT INTO hosts(name, address, os_id, os_version, os_name) VALUES "
                       "('cve-host-2', '192.0.2.11', 'ubuntu', '24.04', 'Ubuntu 24.04.3 LTS')")
    for hid in (ubuntu_host, other):
        cves.store_inventory(db.one("SELECT * FROM hosts WHERE id = ?", (hid,)), [("openssh", "1:9.6p1-3ubuntu13")])

    running, most = 0, 0
    real_query = cves._query

    async def counting_query(*args):
        nonlocal running, most
        running += 1
        most = max(most, running)
        try:
            return await real_query(*args)
        finally:
            running -= 1

    monkeypatch.setattr(cves, "_query", counting_query)

    async def both():
        await asyncio.gather(cves.assess(ubuntu_host), cves.assess(other))

    try:
        asyncio.run(both())
        assert most == 1
        live = cves.report("live", host_id=ubuntu_host)["items"]
        assert len(live) == 5 and all(g["score"] == 8.1 and g["severity"] == "high" for g in live)
        assert all(g["summary"] == "upstream" for g in live)
        fetches = [c for c in fake.calls if "/vulns/" in c]
        assert len(fetches) == 10 and len(set(fetches)) == 10  # each record downloaded once across both hosts
    finally:
        db.execute("DELETE FROM hosts WHERE id = ?", (other,))


def test_grouping_is_cached_until_something_changes(ubuntu_host, monkeypatch):
    fake = FakeOSV(RECORDS, {("openssh", "1:9.6p1-3ubuntu13"): ["UBUNTU-CVE-2026-1"]})
    monkeypatch.setattr(cves, "_http", fake)
    host = db.one("SELECT * FROM hosts WHERE id = ?", (ubuntu_host,))
    cves.store_inventory(host, [("openssh", "1:9.6p1-3ubuntu13")])
    asyncio.run(cves.assess(ubuntu_host))

    first = cves.grouped("live", ubuntu_host)
    assert cves.grouped("live", ubuntu_host) is first  # page polls reuse the result
    db.execute("UPDATE hosts SET name = 'renamed' WHERE id = ?", (ubuntu_host,))
    assert cves.grouped("live", ubuntu_host)[0]["hosts"][0]["host_name"] == "renamed"
    cves.store_inventory(host, [("openssh", "1:9.6p1-3ubuntu13.9")])
    asyncio.run(cves.assess(ubuntu_host))
    assert cves.grouped("live", ubuntu_host) == []  # patched: findings changed, cache rebuilt


def test_unsupported_os_never_calls_osv(ubuntu_host, monkeypatch):
    fake = FakeOSV([], {})
    monkeypatch.setattr(cves, "_http", fake)
    db.execute("UPDATE hosts SET os_id = 'fedora', os_version = '43', os_name = 'Fedora 43' WHERE id = ?", (ubuntu_host,))
    cves.store_inventory(db.one("SELECT * FROM hosts WHERE id = ?", (ubuntu_host,)), [("openssh", "9.9p1-1.fc43")])
    asyncio.run(cves.assess(ubuntu_host))
    inv = db.one("SELECT * FROM host_inventory WHERE host_id = ?", (ubuntu_host,))
    assert inv["coverage"] == "unsupported" and "Fedora 43" in inv["note"] and fake.calls == []


def test_inventory_parsers():
    from don_patcher import distros
    apt = distros.AptAdapter().parse_inventory(
        "ii \topenssh\t1:9.6p1-3ubuntu13\nii \topenssh\t1:9.6p1-3ubuntu13\nrc \told\t1.0\nii \tzlib\t1:1.3.dfsg-3.1ubuntu2\n")
    assert apt == [("openssh", "1:9.6p1-3ubuntu13"), ("zlib", "1:1.3.dfsg-3.1ubuntu2")]
    rpm = distros.DnfAdapter().parse_inventory("openssl-libs\t1\t3.0.7-27.el9\nbash\t0\t5.1.8-9.el9\ngpg-pubkey\t0\tx-y\n")
    assert rpm == [("bash", "5.1.8-9.el9"), ("openssl-libs", "1:3.0.7-27.el9")]


def test_cve_api(ubuntu_host, monkeypatch):
    monkeypatch.setattr(cves, "_http", FakeOSV(RECORDS, {("openssh", "1:9.6p1-3ubuntu13"): ["UBUNTU-CVE-2026-1"]}))
    cves.store_inventory(db.one("SELECT * FROM hosts WHERE id = ?", (ubuntu_host,)), [("openssh", "1:9.6p1-3ubuntu13")])
    asyncio.run(cves.assess(ubuntu_host))
    with TestClient(app) as client:
        assert client.post("/api/login", json={"username": "admin", "password": "test-password-123"}, headers=H).status_code == 200
        s = client.get("/api/cves/summary").json()
        assert s["live"] >= 1 and s["critical"] >= 1
        assert any(c["id"] == ubuntu_host and c["coverage"] == "ok" for c in s["coverage"])
        items = client.get("/api/cves", params={"host_id": ubuntu_host}).json()["items"]
        assert items[0]["key"] == "CVE-2026-1"
        assert client.get("/api/cves/detail", params={"key": "CVE-2026-1"}).json()["hosts"][0]["host_id"] == ubuntu_host
        assert client.get("/api/cves/detail", params={"key": "CVE-1999-0001"}).status_code == 404
        assert client.get("/api/cves", params={"min_severity": "bogus"}).status_code == 422
        host = client.get(f"/api/hosts/{ubuntu_host}").json()
        assert host["cves"]["total"] == 1 and host["cves"]["top"][0]["key"] == "CVE-2026-1"


@pytest.mark.skipif(not shutil.which("bash") or not shutil.which("awk"), reason="needs bash and awk")
def test_apt_fix_script_upgrades_binaries_built_from_the_source():
    from don_patcher import distros
    script = distros.AptAdapter().fix_script(["openssl", "glibc"])
    # Stand-ins for dpkg-query and apt-get, so the real selection logic runs.
    fakes = (
        "dpkg-query() { printf 'ii \topenssl:amd64\topenssl\nii \tlibssl3t64:amd64\topenssl\n"
        "ii \tlibc6:amd64\tglibc\nrc \tlibc-old:amd64\tglibc\nii \tcurl:amd64\tcurl\n"
        "ii \topenssl-provider-legacy:amd64\topenssl-provider\n'; }\n"
        "apt-get() { echo \"apt-get $*\"; }\n"
    )
    out = subprocess.run(["bash", "-c", fakes + script], capture_output=True, text=True, check=True).stdout
    assert "Upgrading: openssl:amd64 libssl3t64:amd64 libc6:amd64" in out
    assert out.strip().endswith("install --only-upgrade openssl:amd64 libssl3t64:amd64 libc6:amd64")
    with pytest.raises(ValueError):
        distros.AptAdapter().fix_script(["openssl; reboot"])
    assert "upgrade openssl-libs" in distros.DnfAdapter().fix_script(["openssl-libs"])


def test_cve_fix_api_and_job(ubuntu_host, monkeypatch):
    from contextlib import asynccontextmanager
    from don_patcher import jobs
    monkeypatch.setattr(cves, "_http", FakeOSV(RECORDS, {("openssh", "1:9.6p1-3ubuntu13"): ["UBUNTU-CVE-2026-1"],
                                                       ("openssl", "3.0.13-0ubuntu3"): ["UBUNTU-CVE-2026-2"]}))
    db.execute("UPDATE hosts SET os_family = 'apt' WHERE id = ?", (ubuntu_host,))
    host = db.one("SELECT * FROM hosts WHERE id = ?", (ubuntu_host,))
    cves.store_inventory(host, [("openssh", "1:9.6p1-3ubuntu13"), ("openssl", "3.0.13-0ubuntu3")])
    asyncio.run(cves.assess(ubuntu_host))

    queued = []
    monkeypatch.setattr(jobs, "enqueue", lambda host_id, kind, **kw: queued.append((host_id, kind, kw)) or 77)
    with TestClient(app) as client:
        assert client.post("/api/login", json={"username": "admin", "password": "test-password-123"}, headers=H).status_code == 200
        r = client.post("/api/cves/fix", json={"key": "CVE-2026-1", "reboot": "never"}, headers=H)
        assert r.status_code == 200 and r.json()["jobs"] == [{"host_id": ubuntu_host, "host_name": "cve-host", "job_id": 77}]
        assert queued == [(ubuntu_host, "patch", {"mode": "cve", "packages": ["openssh"], "reboot": "never",
                                                  "user": "admin", "params": {"cve": "CVE-2026-1"}})]
        assert client.post("/api/cves/fix", json={"key": "CVE-2026-2"}, headers=H).status_code == 400  # no fixed version
        assert client.post("/api/cves/fix", json={"key": "CVE-1999-0001"}, headers=H).status_code == 404
        assert client.post("/api/cves/fix", json={"key": "CVE-2026-1"}).status_code == 403  # CSRF header required

    # The job upgrades just that package, re-scans, and reports the CVE resolved.
    scripts = []

    @asynccontextmanager
    async def fake_session(h):
        yield object()

    async def fake_run(conn, script, **kw):
        scripts.append(script)
        return 0, "", ""

    async def fake_scan(hid, jl):
        cves.store_inventory(host, [("openssh", "1:9.6p1-3ubuntu13.9"), ("openssl", "3.0.13-0ubuntu3")])

    monkeypatch.setattr(jobs.ssh, "session", fake_session)
    monkeypatch.setattr(jobs.ssh, "run", fake_run)
    monkeypatch.setattr(jobs, "scan_host", fake_scan)
    job_id = db.execute("INSERT INTO jobs(host_id, kind, mode, packages, reboot, status, params) "
                        "VALUES (?, 'patch', 'cve', ?, 'never', 'running', ?)",
                        (ubuntu_host, json.dumps(["openssh"]), json.dumps({"cve": "CVE-2026-1"})))
    log = jobs.JobLog(job_id)
    asyncio.run(jobs.patch_host(ubuntu_host, db.one("SELECT * FROM jobs WHERE id = ?", (job_id,)), log))
    assert 'SRCS=" openssh "' in scripts[0]
    assert "CVE-2026-1 is resolved on this host" in "".join(log.parts)
    assert [g["key"] for g in cves.report("resolved", host_id=ubuntu_host)["items"]] == ["CVE-2026-1"]


def test_auto_fix_exploited(ubuntu_host, monkeypatch):
    from don_patcher import jobs
    monkeypatch.setattr(cves, "_http", FakeOSV(RECORDS, {("openssh", "1:9.6p1-3ubuntu13"): ["UBUNTU-CVE-2026-1", "USN-9999-1"],
                                                       ("openssl", "3.0.13-0ubuntu3"): ["UBUNTU-CVE-2026-2"]}))
    db.execute("DELETE FROM settings")
    db.execute("UPDATE hosts SET os_family = 'apt' WHERE id = ?", (ubuntu_host,))
    cves.store_inventory(db.one("SELECT * FROM hosts WHERE id = ?", (ubuntu_host,)),
                         [("openssh", "1:9.6p1-3ubuntu13"), ("openssl", "3.0.13-0ubuntu3")])
    asyncio.run(cves.assess(ubuntu_host))

    # Only the exploited CVE (CVE-2026-1, on the KEV list) is picked; CVE-2026-2 isn't exploited.
    assert cves.auto_fix_targets() == [(ubuntu_host, "CVE-2026-1", ["openssh"])]

    queued = []

    def fake_enqueue(host_id, kind, **kw):
        queued.append((host_id, kind, kw))
        return db.execute("INSERT INTO jobs(host_id, kind, mode, packages, reboot, status, created_by, params) "
                          "VALUES (?, ?, ?, '[]', ?, 'queued', ?, ?)",
                          (host_id, kind, kw["mode"], kw["reboot"], kw["user"], json.dumps(kw["params"])))

    monkeypatch.setattr(jobs, "enqueue", fake_enqueue)
    try:
        assert cves.auto_fix_settings()["enabled"]  # on by default
        assert len(asyncio.run(jobs.auto_fix_exploited())) == 1
        assert queued[0][2]["params"] == {"cve": "CVE-2026-1", "auto": True, "snapshot": False, "keep_snapshots": 2}
        assert queued[0][2]["user"] == "auto-fix" and queued[0][2]["reboot"] == "never"
        # Not queued again while that job is pending, or for a day after it ran.
        assert asyncio.run(jobs.auto_fix_exploited()) == []
        db.execute("UPDATE jobs SET status = 'success' WHERE host_id = ?", (ubuntu_host,))
        assert cves.auto_fix_targets() == []
        db.execute("UPDATE jobs SET created = datetime('now', '-25 hours') WHERE host_id = ?", (ubuntu_host,))
        assert cves.auto_fix_targets() == [(ubuntu_host, "CVE-2026-1", ["openssh"])]

        db.set_setting("auto_fix", {"enabled": False})  # keep the app's scheduler out of the way
        with TestClient(app) as client:
            assert client.post("/api/login", json={"username": "admin", "password": "test-password-123"}, headers=H).status_code == 200
            r = client.put("/api/cves/auto-fix", json={"enabled": False, "reboot": "if_required"}, headers=H)
            assert r.status_code == 200 and r.json()["enabled"] is False and r.json()["queued"] == 0
            assert client.get("/api/cves/auto-fix").json() == {"enabled": False, "reboot": "if_required",
                                                                 "snapshot": False, "keep_snapshots": 2}
            assert client.put("/api/cves/auto-fix", json={"enabled": True, "keep_snapshots": 50}, headers=H).status_code == 422
            # Turning it on acts straight away on what's waiting.
            r = client.put("/api/cves/auto-fix", json={"enabled": True, "reboot": "if_required", "snapshot": True}, headers=H)
            assert r.json()["queued"] == 1 and queued[-1][2]["reboot"] == "if_required" and queued[-1][2]["params"]["snapshot"]
    finally:
        db.execute("DELETE FROM jobs WHERE host_id = ?", (ubuntu_host,))
        db.execute("DELETE FROM settings")


def test_automatic_fix_never_reboots_a_proxmox_node(ubuntu_host, monkeypatch):
    from contextlib import asynccontextmanager
    from don_patcher import jobs
    db.execute("UPDATE hosts SET os_family = 'apt' WHERE id = ?", (ubuntu_host,))
    commands = []

    @asynccontextmanager
    async def fake_session(h):
        yield object()

    async def fake_run(conn, script, **kw):
        commands.append(script)
        return 0, "", ""

    async def fake_scan(hid, jl):
        pass

    async def fake_report(*args):
        pass

    monkeypatch.setattr(jobs.ssh, "session", fake_session)
    monkeypatch.setattr(jobs.ssh, "run", fake_run)
    monkeypatch.setattr(jobs, "scan_host", fake_scan)
    monkeypatch.setattr(jobs, "_report_cve_fix", fake_report)
    monkeypatch.setattr(jobs.pve, "is_pve", lambda host: True)
    job_id = db.execute("INSERT INTO jobs(host_id, kind, mode, packages, reboot, status, params) "
                        "VALUES (?, 'patch', 'cve', ?, 'always', 'running', ?)",
                        (ubuntu_host, json.dumps(["openssh"]), json.dumps({"cve": "CVE-2026-1", "auto": True})))
    log = jobs.JobLog(job_id)
    try:
        asyncio.run(jobs.patch_host(ubuntu_host, db.one("SELECT * FROM jobs WHERE id = ?", (job_id,)), log))
    finally:
        db.execute("DELETE FROM jobs WHERE id = ?", (job_id,))
    assert "never reboots it" in "".join(log.parts)
    assert len(commands) == 1  # the fix only: no reboot command
