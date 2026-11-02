"""Distribution release lifecycle (end-of-life and newer releases) from endoflife.date.

Data is fetched per product, cached on disk and refreshed daily. Lookups are
synchronous and served from the cache so the API never waits on the network.
"""

import asyncio
import json
import logging
import time
import urllib.request
from datetime import date

from . import __version__, config

log = logging.getLogger("don_patcher.releases")

API_URL = "https://endoflife.date/api/{product}.json"
CACHE_FILE = config.DATA_DIR / "release-cache.json"
TTL_SECONDS = 24 * 3600
EOL_SOON_DAYS = 90

# os-release ID -> endoflife.date product
PRODUCTS = {
    "ubuntu": "ubuntu",
    "debian": "debian",
    "rocky": "rocky-linux",
    "almalinux": "almalinux",
    "rhel": "rhel",
    "centos": "centos-stream",
    "fedora": "fedora",
    "ol": "oracle-linux",
    "amzn": "amazon-linux",
    "opensuse-leap": "opensuse",
    "sles": "sles",
    "proxmox-ve": "proxmox-ve",
}

UPGRADE_HINTS = {
    "ubuntu": "Run 'do-release-upgrade' on the host.",
    "debian": "Point APT sources at the new codename, then run 'apt full-upgrade' (see the Debian release notes).",
    "proxmox-ve": "Follow the Proxmox upgrade guide and run the 'pveXtoY' checker first.",
    "fedora": "Use 'dnf system-upgrade download --releasever=N' then 'dnf system-upgrade reboot'.",
    "rocky-linux": "Major upgrades need an in-place tool such as ELevate/Leapp, or a rebuild.",
    "almalinux": "Major upgrades need ELevate/Leapp, or a rebuild.",
    "rhel": "Major upgrades use Leapp.",
    "oracle-linux": "Major upgrades use Leapp.",
    "centos-stream": "Migrate to the next CentOS Stream or a RHEL rebuild.",
    "opensuse": "Use 'zypper --releasever=N dup' after updating repositories.",
    "sles": "Use SUSE Migration Services ('zypper migration' / 'suse-migration').",
    "amazon-linux": "Amazon Linux major versions require a new instance.",
}

_cache: dict[str, dict] = {}


def load_cache() -> None:
    global _cache
    try:
        _cache = json.loads(CACHE_FILE.read_text())
    except (OSError, ValueError):
        _cache = {}


def _save_cache() -> None:
    try:
        CACHE_FILE.write_text(json.dumps(_cache))
    except OSError:
        log.warning("Could not write %s", CACHE_FILE)


def _fetch(product: str) -> list[dict]:
    req = urllib.request.Request(API_URL.format(product=product),
                                 headers={"User-Agent": f"don-patcher/{__version__}"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.load(resp)
    if not isinstance(data, list):
        raise ValueError("unexpected response format")
    return data


async def refresh(products, force: bool = False) -> None:
    """Fetch lifecycle data for the given products if missing or stale. Never raises."""
    changed = False
    for product in {p for p in products if p}:
        entry = _cache.get(product)
        if entry and not force and time.time() - entry["fetched"] < TTL_SECONDS:
            continue
        try:
            releases = await asyncio.to_thread(_fetch, product)
        except Exception as exc:
            log.warning("Release data refresh for %s failed: %s", product, exc)
            continue
        _cache[product] = {"fetched": time.time(), "releases": releases}
        changed = True
    if changed:
        _save_cache()


def product_for(host: dict) -> tuple[str | None, str]:
    """Return (endoflife product, version) for a host row, falling back to os-release data."""
    product = host.get("release_product") or PRODUCTS.get(host.get("os_id") or "")
    version = host.get("release_version") or host.get("os_version") or ""
    return product, version


def _to_date(value) -> date | None:
    if isinstance(value, str):
        try:
            return date.fromisoformat(value[:10])
        except ValueError:
            return None
    return None


def _match_cycle(releases: list[dict], version: str) -> dict | None:
    by_cycle = {str(r.get("cycle")): r for r in releases}
    candidate = version
    while candidate:
        if candidate in by_cycle:
            return by_cycle[candidate]
        candidate = candidate.rsplit(".", 1)[0] if "." in candidate else ""
    return None


def _released(releases: list[dict], today: date) -> list[dict]:
    """Releases already out, oldest first."""
    out = [r for r in releases if (_to_date(r.get("releaseDate")) or date.max) <= today]
    out.sort(key=lambda r: _to_date(r.get("releaseDate")))
    return out


def status_for(host: dict, today: date | None = None) -> dict:
    today = today or date.today()
    product, version = product_for(host)
    unknown = {"status": "unknown", "product": product, "version": version}
    if not product or not version:
        return unknown
    releases = (_cache.get(product) or {}).get("releases")
    if not releases:
        return unknown
    current = _match_cycle(releases, version)
    if not current:
        return {**unknown, "note": f"Version {version} not found in lifecycle data"}

    released = _released(releases, today)
    newest = released[-1] if released else current
    lts_releases = [r for r in released if r.get("lts")]
    newest_lts = lts_releases[-1] if lts_releases else None

    # Ubuntu LTS hosts normally move LTS-to-LTS; everything else targets the newest release.
    target = newest_lts if (product == "ubuntu" and current.get("lts") and newest_lts) else newest
    current_date = _to_date(current.get("releaseDate")) or date.min
    upgrade_to = None
    if str(target.get("cycle")) != str(current.get("cycle")) and (_to_date(target.get("releaseDate")) or date.min) > current_date:
        upgrade_to = str(target["cycle"])

    eol_value = current.get("eol")
    eol = _to_date(eol_value)
    if eol_value is True or (eol and eol <= today):
        status = "eol"
    elif eol and (eol - today).days <= EOL_SOON_DAYS:
        status = "eol_soon"
    elif upgrade_to:
        status = "upgrade"
    else:
        status = "current"

    return {
        "status": status,
        "product": product,
        "version": version,
        "cycle": str(current.get("cycle")),
        "codename": current.get("codename"),
        "lts": bool(current.get("lts")),
        "eol": eol.isoformat() if eol else None,
        "days_left": (eol - today).days if eol else None,
        "latest_point": current.get("latest"),
        "newest": str(newest.get("cycle")),
        "newest_lts": str(newest_lts["cycle"]) if newest_lts and product == "ubuntu" else None,
        "upgrade_to": upgrade_to,
        "hint": UPGRADE_HINTS.get(product) if (upgrade_to or status == "eol") else None,
    }


# Products with a scripted, single-command in-place upgrade path.
AUTO_UPGRADE = {"ubuntu", "debian", "fedora", "opensuse"}


def upgrade_plan(host: dict, today: date | None = None) -> dict:
    """Work out whether a one-click release upgrade is possible and to which release.

    Upgrades go one supported step at a time (Fedora may skip one release).
    """
    today = today or date.today()
    status = status_for(host, today)
    product = status["product"]
    if status["status"] == "unknown":
        return {"available": False, "reason": "No release lifecycle data for this host."}
    released = _released(_cache[product]["releases"], today)
    cycles = [str(r.get("cycle")) for r in released]
    if status["cycle"] not in cycles or cycles[-1] == status["cycle"]:
        return {"available": False, "reason": "Already on the newest release."}
    if product not in AUTO_UPGRADE:
        return {"available": False,
                "reason": f"One-click release upgrades aren't supported for {product}. {UPGRADE_HINTS.get(product, '')}".strip()}

    index = cycles.index(status["cycle"])
    target = released[index + 1]
    note = None
    if product == "ubuntu":
        if status["lts"]:
            # LTS installs default to Prompt=lts and move straight to the next LTS.
            target = next((r for r in released[index + 1:] if r.get("lts")), None)
            if target is None:
                return {"available": False, "reason": "Already on the newest LTS release."}
        note = "do-release-upgrade moves one release per run; repeat until the host is current."
    elif product == "fedora":
        current_num = int(float(status["cycle"]))
        candidates = [r for r in released[index + 1:] if int(float(r["cycle"])) <= current_num + 2]
        target = candidates[-1] if candidates else target
    elif product == "opensuse":
        if str(target["cycle"]).split(".")[0] != status["cycle"].split(".")[0]:
            return {"available": False,
                    "reason": f"openSUSE Leap {status['cycle']} → {target['cycle']} is a major migration; "
                              "use opensuse-migration-tool on the host."}

    codename = (target.get("codename") or "").split()[0].lower() if target.get("codename") else None
    if product == "debian" and not codename:
        return {"available": False, "reason": "Unknown codename for the target Debian release."}
    return {
        "available": True,
        "product": product,
        "current": status["cycle"],
        "target": str(target["cycle"]),
        "codename": codename,
        "note": note,
    }
