"""Vulnerability tracking: installed packages checked against OSV.dev, flagged with CISA KEV.

Each scan records the host's installed packages (Debian/Ubuntu source packages,
RPM names elsewhere). An assessment sends them to OSV.dev for the host's exact
distro release, caches the advisories, and records which vulnerabilities affect
which host. History is kept: a finding that stops being reported (patched or
package removed) is marked resolved rather than deleted.
"""

import asyncio
import json
import logging
import math
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from . import __version__, config, db

log = logging.getLogger("don_patcher.cves")

OSV_API = "https://api.osv.dev/v1"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_TTL = 24 * 3600
REASSESS_AFTER = timedelta(hours=24)
BATCH = 500
FETCH_CONCURRENCY = 8
# Advisories are downloaded, trimmed and saved this many at a time, so full OSV records
# (kernel CVEs can be megabytes each) never pile up in memory.
FETCH_CHUNK = 200
# Every supported distro feed has advisories for openssh; querying it at version "0" tells us
# whether OSV has data for an ecosystem at all (EOL releases are dropped).
PROBE_PACKAGE = "openssh"

SEVERITY_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "unknown": 1, "negligible": 0}
_DISTRO_LABELS = {"critical": "critical", "important": "high", "high": "high", "moderate": "medium",
                  "medium": "medium", "low": "low", "negligible": "negligible", "unimportant": "negligible"}

_kev: dict[str, dict] = {}
_kev_loaded = 0.0
_locks: dict[int, asyncio.Lock] = defaultdict(asyncio.Lock)
_background: set[asyncio.Task] = set()
# One assessment at a time: "Scan all" would otherwise download every host's advisories at once.
_assess_gate = asyncio.Semaphore(1)
# Grouped findings are rebuilt only when findings, advisories or the KEV list change, not on every
# page refresh: the pages poll every few seconds and grouping thousands of advisories isn't free.
_generation = 0
_grouped: dict[tuple, tuple] = {}


def _changed() -> None:
    global _generation
    _generation += 1


def _kev_file():
    return config.DATA_DIR / "kev.json"


def _http(method: str, url: str, body=None, timeout: float = 60):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"User-Agent": f"don-patcher/{__version__}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.load(resp)


# ---------------------------------------------------------------- ecosystems & severity

def ecosystem_for(host: dict) -> tuple[str | None, str]:
    """OSV ecosystem name for a host, and a note explaining any limits."""
    os_id = (host.get("os_id") or "").lower()
    version = host.get("os_version") or ""
    major = version.split(".")[0]
    note = ""
    if host.get("release_product") == "proxmox-ve":
        note = "Debian base packages only; Proxmox's own packages aren't tracked by OSV."
    if os_id == "ubuntu" and re.fullmatch(r"\d+\.\d+", version):
        lts = version.endswith(".04") and int(major) % 2 == 0
        return f"Ubuntu:{version}{':LTS' if lts else ''}", note
    if os_id == "debian" and major.isdigit():
        return f"Debian:{major}", note
    if os_id == "rocky" and major.isdigit():
        return f"Rocky Linux:{major}", note
    if os_id == "almalinux" and major.isdigit():
        return f"AlmaLinux:{major}", note
    if os_id == "opensuse-leap" and version:
        return f"openSUSE:Leap {version}", note
    if os_id == "opensuse-tumbleweed":
        return "openSUSE:Tumbleweed", note
    return None, f"OSV.dev has no vulnerability feed for {host.get('os_name') or os_id or 'this OS'} yet."


def _roundup(value: float) -> float:
    """CVSS v3.1 'Roundup': smallest number with one decimal place >= value."""
    scaled = round(value * 100000)
    return scaled / 100000.0 if scaled % 10000 == 0 else (math.floor(scaled / 10000) + 1) / 10.0


def cvss3_score(vector: str) -> float | None:
    """Base score of a CVSS v3.x vector, e.g. 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H' -> 8.1."""
    try:
        m = dict(part.split(":", 1) for part in vector.split("/")[1:])
        changed = m["S"] == "C"
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]]
        ac = {"L": 0.77, "H": 0.44}[m["AC"]]
        pr = ({"N": 0.85, "L": 0.68, "H": 0.5} if changed else {"N": 0.85, "L": 0.62, "H": 0.27})[m["PR"]]
        ui = {"N": 0.85, "R": 0.62}[m["UI"]]
        cia = {"H": 0.56, "L": 0.22, "N": 0.0}
        iss = 1 - (1 - cia[m["C"]]) * (1 - cia[m["I"]]) * (1 - cia[m["A"]])
    except (KeyError, ValueError):
        return None
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * av * ac * pr * ui
    return _roundup(min((1.08 if changed else 1) * (impact + exploitability), 10))


def label_for_score(score: float) -> str:
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    return "low" if score > 0 else "negligible"


def trim(record: dict) -> dict:
    """Keep what the UI needs from an OSV record, with severity worked out."""
    cves = []
    for cve in (record.get("upstream") or []) + (record.get("aliases") or []) + (record.get("related") or []) + [record["id"]]:
        if cve.startswith("CVE-") and cve not in cves:
            cves.append(cve)
    vectors = [s["score"] for s in record.get("severity") or [] if s.get("type") == "CVSS_V3" and s.get("score")]
    scores = [s for s in (cvss3_score(v) for v in vectors) if s is not None]
    distro = next((s.get("score") for s in record.get("severity") or [] if s.get("type") == "Ubuntu"), None)
    if m := re.match(r"^(Critical|Important|Moderate|Low):", record.get("summary") or ""):
        distro = m.group(1)
    affected = []
    for a in record.get("affected") or []:
        pkg = a.get("package") or {}
        fixed = [e["fixed"] for r in a.get("ranges") or [] for e in r.get("events") or [] if "fixed" in e]
        affected.append({"ecosystem": pkg.get("ecosystem"), "name": pkg.get("name"), "fixed": fixed,
                         "urgency": (a.get("ecosystem_specific") or {}).get("urgency")})
    return {
        "id": record["id"], "cves": cves, "summary": (record.get("summary") or "").strip(),
        "details": (record.get("details") or "").strip()[:2000], "published": record.get("published"),
        "modified": record.get("modified"), "score": max(scores) if scores else None,
        "vector": vectors[0] if vectors else None, "distro_severity": distro, "affected": affected,
        "refs": [r["url"] for r in record.get("references") or [] if r.get("url")][:8],
    }


def severity_for(rec: dict, ecosystem: str | None = None, package: str | None = None) -> str:
    """One severity label for a finding. A distro saying 'negligible/unimportant' wins: it
    has judged the issue doesn't matter for its build. Otherwise CVSS, then the distro label."""
    urgency = next((a.get("urgency") for a in rec.get("affected") or []
                    if a.get("ecosystem") == ecosystem and a.get("name") == package and a.get("urgency")), None)
    distro = (rec.get("distro_severity") or urgency or "").lower()
    if _DISTRO_LABELS.get(distro) == "negligible":
        return "negligible"
    if rec.get("score") is not None:
        return label_for_score(rec["score"])
    return _DISTRO_LABELS.get(distro, "unknown")


def fixed_version(rec: dict, ecosystem: str, package: str) -> str | None:
    for a in rec.get("affected") or []:
        if a.get("ecosystem") == ecosystem and a.get("name") == package and a.get("fixed"):
            return a["fixed"][-1]
    return None


# ---------------------------------------------------------------- CISA known exploited vulnerabilities

def load_kev() -> None:
    global _kev, _kev_loaded
    try:
        data = json.loads(_kev_file().read_text())
    except (OSError, ValueError):
        return
    _kev = data.get("by_cve", {})
    _kev_loaded = data.get("fetched", 0)
    _changed()


async def refresh_kev(force: bool = False) -> None:
    global _kev, _kev_loaded
    if not config.CVE_ENABLED or (not force and time.time() - _kev_loaded < KEV_TTL):
        return
    try:
        feed = await asyncio.to_thread(_http, "GET", KEV_URL, None, 120)
    except Exception as exc:
        log.warning("CISA KEV download failed: %s", exc)
        return
    _kev = {v["cveID"]: {"added": v.get("dateAdded"), "due": v.get("dueDate"), "name": v.get("vulnerabilityName"),
                         "ransomware": v.get("knownRansomwareCampaignUse") == "Known"}
            for v in feed.get("vulnerabilities", []) if v.get("cveID")}
    _kev_loaded = time.time()
    _changed()
    try:
        _kev_file().write_text(json.dumps({"fetched": _kev_loaded, "by_cve": _kev}))
    except OSError:
        pass


def kev_for(cves: list[str]) -> dict | None:
    for cve in cves:
        if cve in _kev:
            return {"cve": cve, **_kev[cve]}
    return None


# ---------------------------------------------------------------- inventory & assessment

def store_inventory(host: dict, packages: list[tuple[str, str]]) -> None:
    ecosystem, note = ecosystem_for(host)
    db.execute(
        "INSERT INTO host_inventory(host_id, ecosystem, packages, collected, note) VALUES (?, ?, ?, ?, ?) "
        "ON CONFLICT(host_id) DO UPDATE SET ecosystem = excluded.ecosystem, packages = excluded.packages, "
        "collected = excluded.collected, note = excluded.note",
        (host["id"], ecosystem, json.dumps(packages), db.now(), note))


def _set_status(host_id: int, coverage: str, note: str | None) -> None:
    db.execute("UPDATE host_inventory SET assessed = ?, coverage = ?, note = ? WHERE host_id = ?",
               (db.now(), coverage, note, host_id))


def _chunks(items: list, size: int):
    for i in range(0, len(items), size):
        yield items[i:i + size]


_LIGHT_FIELDS = ("cves", "summary", "score", "vector", "distro_severity", "published", "affected")


def load_records(ids, light: bool = False) -> dict[str, dict]:
    """Cached advisories by id. light=True skips details and references, which only the detail view shows."""
    if light:
        cols = ", ".join(f"json_extract(data, '$.{f}') AS {f}" for f in _LIGHT_FIELDS)
        cols += ", substr(json_extract(data, '$.details'), 1, 400) AS details"
    else:
        cols = "data"
    records = {}
    for chunk in _chunks(sorted(set(ids)), 500):
        for row in db.query(f"SELECT id, {cols} FROM vulns WHERE id IN ({','.join('?' * len(chunk))})", chunk):
            if light:
                rec = dict(row)
                rec["cves"] = json.loads(rec["cves"] or "[]")
                rec["affected"] = json.loads(rec["affected"] or "[]")
                records[row["id"]] = rec
            else:
                records[row["id"]] = json.loads(row["data"])
    return records


async def _query(ecosystem: str, packages: list) -> tuple[list[tuple[str, str, str, str]], bool]:
    """Ask OSV which advisories affect each package version. Returns (findings, ecosystem_covered)."""
    queries = [{"package": {"name": PROBE_PACKAGE, "ecosystem": ecosystem}, "version": "0"}]
    queries += [{"package": {"name": name, "ecosystem": ecosystem}, "version": version} for name, version in packages]
    results: list[list[dict]] = []
    for chunk in _chunks(queries, BATCH):
        response = await asyncio.to_thread(_http, "POST", f"{OSV_API}/querybatch", {"queries": chunk})
        for query, result in zip(chunk, response.get("results") or []):
            vulns, token = list(result.get("vulns") or []), result.get("next_page_token")
            while token:
                more = await asyncio.to_thread(_http, "POST", f"{OSV_API}/querybatch",
                                               {"queries": [{**query, "page_token": token}]})
                page = (more.get("results") or [{}])[0]
                vulns += page.get("vulns") or []
                token = page.get("next_page_token")
            results.append(vulns)
    findings = [(name, version, v["id"], v.get("modified"))
                for (name, version), vulns in zip(packages, results[1:]) for v in vulns]
    return findings, bool(results and results[0])


def _wants_upstream_score(rec: dict) -> bool:
    """No CVSS of its own, has a CVE, and the distro hasn't already dismissed it as unimportant."""
    if rec["score"] is not None or not rec["cves"]:
        return False
    if (rec.get("distro_severity") or "").lower() == "negligible":
        return False
    urgencies = [a.get("urgency") for a in rec["affected"] if a.get("urgency")]
    return not urgencies or not all(u == "unimportant" for u in urgencies)


def _get_trimmed(vid: str) -> dict:
    return trim(_http("GET", f"{OSV_API}/vulns/{urllib.parse.quote(vid, safe=':')}"))


async def _download(ids: list[str], sem: asyncio.Semaphore) -> list[dict]:
    """Fetch OSV records, trimming each one in the worker thread so the full record never reaches the event loop."""
    async def get(vid: str):
        async with sem:
            try:
                return await asyncio.to_thread(_get_trimmed, vid)
            except urllib.error.HTTPError as exc:
                # Upstream CVE records sometimes aren't published to OSV yet; that's expected.
                (log.debug if exc.code == 404 else log.warning)("Could not fetch %s: %s", vid, exc)
            except Exception as exc:
                log.warning("Could not fetch %s: %s", vid, exc)
            return None

    return [r for r in await asyncio.gather(*(get(v) for v in ids)) if r]


def _save(records: list[dict]) -> None:
    with db.transaction() as conn:
        conn.executemany("INSERT OR REPLACE INTO vulns(id, modified, data, fetched) VALUES (?, ?, ?, ?)",
                         [(r["id"], r["modified"], json.dumps(r), db.now()) for r in records])
    _changed()


def _upstream_scores(ids) -> dict[str, dict]:
    found = {}
    for chunk in _chunks(sorted(set(ids)), 500):
        for row in db.query("SELECT id, json_extract(data, '$.score') AS score, json_extract(data, '$.vector') AS vector, "
                            "json_extract(data, '$.summary') AS summary FROM vulns "
                            f"WHERE id IN ({','.join('?' * len(chunk))})", chunk):
            found[row["id"]] = row
    return found


async def _fetch_records(wanted: dict[str, str | None]) -> None:
    """Download advisories that are new or changed since they were cached."""
    cached = {}
    for chunk in _chunks(sorted(wanted), 500):
        for row in db.query(f"SELECT id, modified FROM vulns WHERE id IN ({','.join('?' * len(chunk))})", chunk):
            cached[row["id"]] = row["modified"]
    need = [vid for vid, modified in wanted.items() if vid not in cached or (modified and cached[vid] != modified)]
    del cached
    sem = asyncio.Semaphore(FETCH_CONCURRENCY)
    for ids in _chunks(need, FETCH_CHUNK):
        records = await _download(ids, sem)
        # Distro records without a CVSS vector borrow it from the upstream CVE record.
        lookups = {r["cves"][0] for r in records if _wants_upstream_score(r)}
        known = await asyncio.to_thread(_upstream_scores, lookups)
        fetched = await _download([c for c in lookups if c not in known], sem)
        await asyncio.to_thread(_save, fetched)
        known.update({r["id"]: r for r in fetched})
        for r in records:
            upstream = known.get(r["cves"][0]) if r["score"] is None and r["cves"] else None
            if upstream and upstream["score"] is not None:
                r["score"], r["vector"], r["score_source"] = upstream["score"], upstream["vector"], r["cves"][0]
            if upstream and not r["summary"]:
                r["summary"] = upstream["summary"] or ""
        await asyncio.to_thread(_save, records)


def _record(host_id: int, ecosystem: str, findings: list[tuple[str, str, str, str]]) -> None:
    records = load_records((vid for _, _, vid, _ in findings), light=True)
    current = {}
    for name, version, vid, _ in findings:
        rec = records.get(vid) or {}
        current[(vid, name)] = (version, fixed_version(rec, ecosystem, name))
    del records
    now = db.now()
    with db.transaction() as conn:
        existing = {(r["vuln_id"], r["package"]): dict(r) for r in
                    conn.execute("SELECT * FROM host_vulns WHERE host_id = ?", (host_id,)).fetchall()}
        for (vid, name), (version, fixed) in current.items():
            if (vid, name) in existing:
                conn.execute("UPDATE host_vulns SET installed_version = ?, fixed_version = ?, last_seen = ?, resolved = NULL "
                             "WHERE host_id = ? AND vuln_id = ? AND package = ?", (version, fixed, now, host_id, vid, name))
            else:
                conn.execute("INSERT INTO host_vulns(host_id, vuln_id, package, installed_version, fixed_version, "
                             "first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?)",
                             (host_id, vid, name, version, fixed, now, now))
        for (vid, name), row in existing.items():
            if (vid, name) not in current and row["resolved"] is None:
                conn.execute("UPDATE host_vulns SET resolved = ? WHERE host_id = ? AND vuln_id = ? AND package = ?",
                             (now, host_id, vid, name))
    _changed()


async def assess(host_id: int) -> None:
    """Check one host's recorded packages against OSV and update its findings. Never raises."""
    if not config.CVE_ENABLED:
        return
    async with _locks[host_id], _assess_gate:
        inv = db.one("SELECT * FROM host_inventory WHERE host_id = ?", (host_id,))
        if not inv:
            return
        if not inv["ecosystem"]:
            _set_status(host_id, "unsupported", inv["note"])
            return
        packages = [tuple(p) for p in json.loads(inv["packages"] or "[]")]
        try:
            findings, covered = await _query(inv["ecosystem"], packages)
            if not covered:
                host = db.one("SELECT * FROM hosts WHERE id = ?", (host_id,)) or {}
                from . import releases  # local import: releases is only needed for this message
                await releases.refresh([releases.product_for(host)[0]])
                eol = releases.status_for(host).get("status") == "eol"
                _set_status(host_id, "none", f"OSV.dev has no data for {inv['ecosystem']}"
                            + (": this release is end of life and no longer gets security tracking or fixes. "
                               "Treat it as vulnerable." if eol else "."))
                return
            await _fetch_records({vid: modified for _, _, vid, modified in findings})
            await refresh_kev()
            await asyncio.to_thread(_record, host_id, inv["ecosystem"], findings)
            note = db.one("SELECT note FROM host_inventory WHERE host_id = ?", (host_id,))["note"]
            _set_status(host_id, "ok", note)
        except Exception as exc:
            log.warning("CVE assessment of host %s failed: %s", host_id, exc)
            _set_status(host_id, "error", f"Lookup failed: {exc}")


def assess_soon(host_id: int) -> None:
    task = asyncio.create_task(assess(host_id))
    _background.add(task)
    task.add_done_callback(_background.discard)


def is_assessing(host_id: int) -> bool:
    return _locks[host_id].locked()


async def assess_due() -> None:
    """Re-check hosts daily so newly published CVEs show up even between scans."""
    await refresh_kev()
    cutoff = (datetime.now(timezone.utc) - REASSESS_AFTER).strftime("%Y-%m-%d %H:%M:%S")
    for row in db.query("SELECT host_id FROM host_inventory WHERE assessed IS NULL OR assessed < ?", (cutoff,)):
        await assess(row["host_id"])


# ---------------------------------------------------------------- reporting

def _summary_text(rec: dict) -> str:
    if rec.get("summary"):
        return rec["summary"]
    details = (rec.get("details") or "").replace("\n", " ")
    first = re.split(r"(?<=[.!?])\s", details, maxsplit=1)[0]
    return first[:220] + ("…" if len(first) > 220 else "")


def _rows(state: str, host_id: int | None = None, key: str | None = None) -> list[dict]:
    sql = ("SELECT hv.*, h.name AS host_name, h.os_name, hi.ecosystem FROM host_vulns hv "
           "JOIN hosts h ON h.id = hv.host_id LEFT JOIN host_inventory hi ON hi.host_id = hv.host_id WHERE 1 = 1")
    params: list = []
    if state == "live":
        sql += " AND hv.resolved IS NULL"
    elif state == "resolved":
        sql += " AND hv.resolved IS NOT NULL"
    if host_id is not None:
        sql += " AND hv.host_id = ?"
        params.append(host_id)
    return db.query(sql, params)


def group(rows: list[dict]) -> list[dict]:
    """Merge per-host, per-package findings into one entry per CVE (or advisory if it has no CVE)."""
    records = load_records((r["vuln_id"] for r in rows), light=True)
    groups: dict[str, dict] = {}
    for r in rows:
        rec = records.get(r["vuln_id"]) or {"id": r["vuln_id"], "cves": [], "affected": []}
        key = rec["cves"][0] if rec.get("cves") else r["vuln_id"]
        severity = severity_for(rec, r["ecosystem"], r["package"])
        g = groups.get(key)
        if g is None:
            g = groups[key] = {"key": key, "cves": list(rec.get("cves") or []), "advisories": [], "summary": "",
                               "score": None, "vector": None, "severity": severity, "packages": [], "hosts": [],
                               "fix_available": False, "first_seen": r["first_seen"], "last_seen": r["last_seen"],
                               "resolved": r["resolved"], "published": rec.get("published")}
        if r["vuln_id"] not in g["advisories"]:
            g["advisories"].append(r["vuln_id"])
        for cve in rec.get("cves") or []:
            if cve not in g["cves"]:
                g["cves"].append(cve)
        g["summary"] = g["summary"] or _summary_text(rec)
        if rec.get("score") is not None and (g["score"] is None or rec["score"] > g["score"]):
            g["score"], g["vector"] = rec["score"], rec.get("vector")
        if SEVERITY_RANK[severity] > SEVERITY_RANK[g["severity"]]:
            g["severity"] = severity
        if r["package"] not in g["packages"]:
            g["packages"].append(r["package"])
        g["fix_available"] |= bool(r["fixed_version"])
        g["first_seen"] = min(g["first_seen"], r["first_seen"])
        g["last_seen"] = max(g["last_seen"], r["last_seen"])
        if r["resolved"]:
            g["resolved"] = max(g["resolved"] or "", r["resolved"])
        # Distros publish a per-CVE record and a notice (USN/DSA) for the same fix: one row per host+package.
        entry = next((h for h in g["hosts"] if h["host_id"] == r["host_id"] and h["package"] == r["package"]), None)
        if entry is None:
            g["hosts"].append({"host_id": r["host_id"], "host_name": r["host_name"], "package": r["package"],
                               "installed": r["installed_version"], "fixed": r["fixed_version"],
                               "advisories": [r["vuln_id"]], "severity": severity, "first_seen": r["first_seen"],
                               "last_seen": r["last_seen"], "resolved": r["resolved"]})
        else:
            entry["advisories"].append(r["vuln_id"])
            entry["fixed"] = entry["fixed"] or r["fixed_version"]
            entry["first_seen"] = min(entry["first_seen"], r["first_seen"])
            entry["last_seen"] = max(entry["last_seen"], r["last_seen"])
            if SEVERITY_RANK[severity] > SEVERITY_RANK[entry["severity"]]:
                entry["severity"] = severity
            # Still live if any of its advisories is live.
            entry["resolved"] = None if not (entry["resolved"] and r["resolved"]) else max(entry["resolved"], r["resolved"])
    for g in groups.values():
        g["kev"] = kev_for(g["cves"])
        g["host_count"] = len({h["host_id"] for h in g["hosts"]})
    return list(groups.values())


def grouped(state: str, host_id: int | None = None) -> list[dict]:
    """group(_rows(...)), cached until something changes. Callers must not modify the result."""
    global _grouped
    # Host names appear in the groups, so a rename or removal also invalidates the cache.
    hosts = db.one("SELECT group_concat(id || ':' || name, ',') AS v FROM hosts")["v"]
    stamp = (_generation, hosts)
    key = (state, host_id)
    cached = _grouped.get(key)
    if cached is not None and cached[0] == stamp:
        return cached[1]
    result = group(_rows(state, host_id))
    if any(v[0] != stamp for v in _grouped.values()):
        _grouped = {}
    _grouped[key] = (stamp, result)
    return result


def _sort_key(g: dict):
    return (g["kev"] is not None, SEVERITY_RANK[g["severity"]], g["score"] or 0, g["fix_available"], g["host_count"])


def report(state: str = "live", host_id: int | None = None, min_severity: str = "low", fixable: bool = False,
           kev: bool = False, q: str = "", limit: int = 300) -> dict:
    items = grouped(state, host_id)
    floor = SEVERITY_RANK.get(min_severity, 0)
    q = q.strip().lower()
    items = [g for g in items
             if SEVERITY_RANK[g["severity"]] >= floor and (not fixable or g["fix_available"]) and (not kev or g["kev"])
             and (not q or q in g["key"].lower() or any(q in p.lower() for p in g["packages"])
                  or q in g["summary"].lower() or any(q in h["host_name"].lower() for h in g["hosts"]))]
    if state == "resolved":
        items.sort(key=lambda g: g["resolved"] or "", reverse=True)
    else:
        items.sort(key=_sort_key, reverse=True)
    return {"total": len(items), "items": items[:limit]}


def summary() -> dict:
    live = grouped("live")
    relevant = [g for g in live if g["severity"] != "negligible"]
    month_ago = (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y-%m-%d %H:%M:%S")
    resolved_recent = {g["key"] for g in grouped("resolved") if (g["resolved"] or "") >= month_ago}
    per_host: dict[int, dict] = defaultdict(lambda: defaultdict(int))
    for g in relevant:
        for hid in {h["host_id"] for h in g["hosts"]}:
            per_host[hid][g["severity"]] += 1
            per_host[hid]["total"] += 1
            per_host[hid]["fixable"] += g["fix_available"]
            per_host[hid]["kev"] += bool(g["kev"])
    coverage = []
    for row in db.query("SELECT h.id, h.name, h.os_name, hi.ecosystem, coalesce(json_array_length(hi.packages), 0) "
                        "AS package_count, hi.collected, hi.assessed, hi.coverage, hi.note "
                        "FROM hosts h LEFT JOIN host_inventory hi ON hi.host_id = h.id ORDER BY h.name"):
        coverage.append({**row, "assessing": is_assessing(row["id"]), "counts": dict(per_host.get(row["id"], {}))})
    return {
        "live": len(relevant),
        "critical": sum(g["severity"] == "critical" for g in relevant),
        "high": sum(g["severity"] == "high" for g in relevant),
        "fixable": sum(g["fix_available"] for g in relevant),
        "kev": sum(bool(g["kev"]) for g in relevant),
        "hosts_affected": len(per_host),
        "resolved_30d": len(resolved_recent),
        "negligible_hidden": len(live) - len(relevant),
        "kev_loaded": _kev_loaded or None,
        "enabled": config.CVE_ENABLED,
        "coverage": coverage,
    }


def detail(key: str) -> dict | None:
    ids = {row["id"] for row in db.query(
        "SELECT v.id FROM vulns v WHERE v.id = ? OR EXISTS (SELECT 1 FROM json_each(v.data, '$.cves') WHERE value = ?)",
        (key, key))} | {key}
    matching = [r for r in _rows("all") if r["vuln_id"] in ids]
    if not matching:
        return None
    g = group(matching)[0]
    records = load_records(g["advisories"])
    g["records"] = [records[a] for a in g["advisories"] if a in records]
    return g


def host_summary(host_id: int) -> dict:
    inv = db.one("SELECT ecosystem, collected, assessed, coverage, note FROM host_inventory WHERE host_id = ?", (host_id,))
    top = report("live", host_id=host_id, min_severity="low", limit=8)
    return {"inventory": inv, "assessing": is_assessing(host_id), "total": top["total"], "top": top["items"]}


# ---------------------------------------------------------------- automatic fixes for exploited CVEs

AUTO_FIX_DEFAULTS = {"enabled": True, "reboot": "never", "snapshot": False, "keep_snapshots": 2}
# A fix that didn't resolve the CVE (fixed version not in the repos yet) is retried after this long.
AUTO_FIX_RETRY = timedelta(hours=24)


def auto_fix_settings() -> dict:
    return {**AUTO_FIX_DEFAULTS, **(db.get_setting("auto_fix") or {})}


def save_auto_fix_settings(settings: dict) -> dict:
    db.set_setting("auto_fix", {k: settings[k] for k in AUTO_FIX_DEFAULTS})
    return auto_fix_settings()


def auto_fix_targets() -> list[tuple[int, str, list[str]]]:
    """(host_id, CVE, packages) for live, known-exploited findings with a fix available that
    haven't had a fix job queued, running, or tried recently."""
    wanted: dict[tuple[int, str], set[str]] = defaultdict(set)
    for g in grouped("live"):
        if not g["kev"]:
            continue
        for h in g["hosts"]:
            if h["fixed"] and h["resolved"] is None:
                wanted[(h["host_id"], g["key"])].add(h["package"])
    if not wanted:
        return []
    since = (datetime.now(timezone.utc) - AUTO_FIX_RETRY).strftime("%Y-%m-%d %H:%M:%S")
    recent = {(r["host_id"], json.loads(r["params"] or "{}").get("cve")) for r in db.query(
        "SELECT host_id, params FROM jobs WHERE kind = 'patch' AND mode = 'cve' "
        "AND (status IN ('queued', 'running') OR created >= ?)", (since,))}
    return [(hid, key, sorted(pkgs)) for (hid, key), pkgs in sorted(wanted.items()) if (hid, key) not in recent]
