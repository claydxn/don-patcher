from datetime import date

import pytest

from don_patcher import distros, releases

UBUNTU = [
    {"cycle": "26.10", "codename": "Stonking Stingray", "releaseDate": "2026-10-15", "eol": "2027-07-01", "lts": False, "latest": "26.10"},
    {"cycle": "26.04", "codename": "Resolute Raccoon", "releaseDate": "2026-04-23", "eol": "2031-05-29", "lts": True, "latest": "26.04.1"},
    {"cycle": "25.10", "codename": "Questing Quokka", "releaseDate": "2025-10-09", "eol": "2026-07-01", "lts": False, "latest": "25.10"},
    {"cycle": "25.04", "codename": "Plucky Puffin", "releaseDate": "2025-04-17", "eol": "2026-01-15", "lts": False, "latest": "25.04"},
    {"cycle": "24.04", "codename": "Noble Numbat", "releaseDate": "2024-04-25", "eol": "2029-05-31", "lts": True, "latest": "24.04.3"},
    {"cycle": "27.04", "codename": "Future", "releaseDate": "2027-04-20", "eol": "2028-01-01", "lts": False, "latest": "27.04"},
]
ROCKY = [
    {"cycle": "10", "releaseDate": "2025-06-11", "eol": "2035-05-31", "lts": False, "latest": "10.2"},
    {"cycle": "9", "releaseDate": "2022-07-14", "eol": "2032-05-31", "lts": False, "latest": "9.8"},
]
PVE = [
    {"cycle": "9", "releaseDate": "2025-08-05", "eol": False, "lts": False, "latest": "9.2"},
    {"cycle": "8", "releaseDate": "2023-06-22", "eol": "2026-08-31", "lts": False, "latest": "8.4"},
]
DEBIAN = [
    {"cycle": "13", "codename": "Trixie", "releaseDate": "2025-08-09", "eol": "2030-06-30", "lts": False, "latest": "13.7"},
    {"cycle": "12", "codename": "Bookworm", "releaseDate": "2023-06-10", "eol": "2028-06-30", "lts": False, "latest": "12.15"},
    {"cycle": "11", "codename": "Bullseye", "releaseDate": "2021-08-14", "eol": "2026-08-31", "lts": False, "latest": "11.11"},
]
FEDORA = [{"cycle": str(n), "releaseDate": released, "eol": "2027-06-01", "lts": False}
          for n, released in [(40, "2024-04-23"), (41, "2024-10-29"), (42, "2025-04-15"), (43, "2025-10-28"), (44, "2026-04-28")]]
OPENSUSE = [
    {"cycle": "16.0", "releaseDate": "2025-10-01", "eol": "2027-10-31", "lts": False},
    {"cycle": "15.6", "releaseDate": "2024-06-12", "eol": "2026-04-30", "lts": False},
    {"cycle": "15.5", "releaseDate": "2023-06-07", "eol": "2024-12-31", "lts": False},
]
TODAY = date(2026, 11, 2)


@pytest.fixture(autouse=True)
def cache(monkeypatch):
    monkeypatch.setattr(releases, "_cache", {
        "ubuntu": {"fetched": 0, "releases": UBUNTU},
        "rocky-linux": {"fetched": 0, "releases": ROCKY},
        "proxmox-ve": {"fetched": 0, "releases": PVE},
        "debian": {"fetched": 0, "releases": DEBIAN},
        "fedora": {"fetched": 0, "releases": FEDORA},
        "opensuse": {"fetched": 0, "releases": OPENSUSE},
    })


def test_ubuntu_eol_non_lts():
    r = releases.status_for({"os_id": "ubuntu", "os_version": "25.04"}, TODAY)
    assert r["status"] == "eol"
    assert r["eol"] == "2026-01-15"
    assert r["upgrade_to"] == "26.10"  # unreleased 27.04 is ignored
    assert r["newest_lts"] == "26.04"
    assert r["hint"]


def test_ubuntu_lts_targets_next_lts():
    r = releases.status_for({"os_id": "ubuntu", "os_version": "24.04"}, TODAY)
    assert r["status"] == "upgrade"
    assert r["upgrade_to"] == "26.04"


def test_current_release():
    r = releases.status_for({"os_id": "ubuntu", "os_version": "26.04"}, TODAY)
    assert r["status"] == "current" and r["upgrade_to"] is None


def test_minor_version_matches_major_cycle():
    r = releases.status_for({"os_id": "rocky", "os_version": "9.4"}, TODAY)
    assert r["cycle"] == "9" and r["latest_point"] == "9.8"
    assert r["status"] == "upgrade" and r["upgrade_to"] == "10"


def test_eol_soon_and_no_date():
    r = releases.status_for({"release_product": "proxmox-ve", "release_version": "8.4.1"}, date(2026, 7, 1))
    assert r["status"] == "eol_soon" and r["days_left"] == 61
    r = releases.status_for({"release_product": "proxmox-ve", "release_version": "9.1.4"}, TODAY)
    assert r["status"] == "current" and r["eol"] is None


def test_unknown():
    assert releases.status_for({"os_id": "gentoo", "os_version": "2.15"}, TODAY)["status"] == "unknown"
    assert releases.status_for({"os_id": "ubuntu", "os_version": "12.04"}, TODAY)["status"] == "unknown"


def test_probe_detects_proxmox_and_container():
    info = distros.parse_probe('ID=debian\nVERSION_ID="12"\nPRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n'
                               "__KERNEL__=6.8.12-1-pve\n__VIRT__=none\n"
                               "__PVE__=pve-manager/8.2.4/faa83925c9641325 (running kernel: 6.8.12-1-pve)\n")
    assert info["release_product"] == "proxmox-ve" and info["release_version"] == "8.2.4"
    assert info["virt"] == "" and info["os_name"].startswith("Proxmox VE 8.2.4")
    info = distros.parse_probe('ID=ubuntu\nVERSION_ID="25.04"\n__VIRT__=lxc\n')
    assert info["virt"] == "lxc" and info["release_product"] == "ubuntu"


def plan(**host):
    return releases.upgrade_plan(host, TODAY)


def test_upgrade_plans():
    p = plan(os_id="ubuntu", os_version="25.04")
    assert p["available"] and p["target"] == "25.10"  # one step at a time
    assert plan(os_id="ubuntu", os_version="24.04")["target"] == "26.04"  # LTS -> next LTS
    assert not plan(os_id="ubuntu", os_version="26.10")["available"]  # newest already
    assert "newest LTS" in plan(os_id="ubuntu", os_version="26.04")["reason"]  # no newer LTS; 26.10 not offered
    p = plan(os_id="debian", os_version="12")
    assert p["target"] == "13" and p["codename"] == "trixie"
    assert plan(os_id="debian", os_version="11")["target"] == "12"
    assert plan(os_id="fedora", os_version="41")["target"] == "43"  # may skip one release
    assert plan(os_id="fedora", os_version="43")["target"] == "44"
    assert plan(os_id="opensuse-leap", os_version="15.5")["target"] == "15.6"
    assert "migration" in plan(os_id="opensuse-leap", os_version="15.6")["reason"]
    assert "Leapp" in plan(os_id="rocky", os_version="9.4")["reason"] or "ELevate" in plan(os_id="rocky", os_version="9.4")["reason"]
    assert not plan(release_product="proxmox-ve", release_version="8.4.1")["available"]
    assert not plan(os_id="gentoo", os_version="1")["available"]


def test_release_upgrade_scripts():
    script, reboot = distros.AptAdapter().release_upgrade_script(plan(os_id="debian", os_version="12"))
    assert "NEW=trixie" in script and "upgrade --without-new-pkgs" in script and reboot is None
    script, _ = distros.AptAdapter().release_upgrade_script(plan(os_id="ubuntu", os_version="25.04"))
    assert "do-release-upgrade -f DistUpgradeViewNonInteractive" in script and "old-releases.ubuntu.com" in script
    script, reboot = distros.DnfAdapter().release_upgrade_script(plan(os_id="fedora", os_version="43"))
    assert "--releasever=44" in script and "system-upgrade reboot" in reboot
    script, _ = distros.ZypperAdapter().release_upgrade_script(plan(os_id="opensuse-leap", os_version="15.5"))
    assert "--releasever=15.6 dup" in script and r"s/15\.5/15.6/g" in script
    with pytest.raises(ValueError):
        distros.AptAdapter().release_upgrade_script({"product": "debian", "codename": "trixie; rm -rf /"})
    with pytest.raises(distros.UnsupportedOS):
        distros.DnfAdapter().release_upgrade_script({"product": "rocky-linux"})
