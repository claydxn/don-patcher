import pytest

from don_patcher import distros

APT_OUTPUT = """\
NOTE: This is only a simulation!
Reading package lists...
Building dependency tree...
Calculating upgrade...
The following packages will be upgraded:
  libssl3 openssl tzdata
Inst libssl3 [3.0.2-0ubuntu1.10] (3.0.2-0ubuntu1.12 Ubuntu:22.04/jammy-updates, Ubuntu:22.04/jammy-security [amd64])
Inst tzdata [2023c-0ubuntu0.22.04.2] (2024a-0ubuntu0.22.04 Ubuntu:22.04/jammy-updates [all]) []
Inst linux-image-6.1.0-18-amd64 (6.1.0-18 Debian-Security:12/stable-security [amd64])
Conf libssl3 (3.0.2-0ubuntu1.12 Ubuntu:22.04/jammy-updates, Ubuntu:22.04/jammy-security [amd64])
"""

DNF_OUTPUT = """\
__UPDATES__

openssl.x86_64                      1:3.0.7-27.el9                 baseos
openssl-libs.x86_64                 1:3.0.7-27.el9                 baseos
a-very-long-package-name-that-wraps.noarch
                                    2.1-3.el9                      appstream
tzdata.noarch                       2024a-1.el9                    baseos
Obsoleting Packages
grub2-tools.x86_64                  1:2.06-70.el9                  baseos
__RC=100
__SECURITY__
RHSA-2024:1234 Important/Sec.  openssl-1:3.0.7-27.el9.x86_64
RHSA-2024:1234 Important/Sec.  openssl-libs-1:3.0.7-27.el9.x86_64
__INSTALLED__
openssl.x86_64 3.0.7-25.el9
openssl-libs.x86_64 3.0.7-25.el9
tzdata.noarch 2023c-1.el9
"""

DNF5_SECURITY = """\
__UPDATES__
openssl.x86_64 1:3.2.2-9.fc41 updates
__RC=100
__SECURITY__
Name               Type     Severity  Package                          Issued
FEDORA-2024-abc123 security Moderate  openssl-1:3.2.2-9.fc41.x86_64   2024-11-01 00:00:00
__INSTALLED__
openssl.x86_64 3.2.2-5.fc41
"""

ZYPPER_OUTPUT = """\
__UPDATES__
<?xml version='1.0'?>
<stream>
<message type="info">Loading repository data...</message>
<update-status version="0.6">
<update-list>
<update kind="package" name="libopenssl3" edition="3.1.4-150600.5.7.1" arch="x86_64" edition-old="3.1.4-150600.5.3.1">
<summary>Secure Sockets</summary><source url="https://updates.suse.com/x" alias="SLE-Module-Basesystem-Updates"/>
</update>
<update kind="package" name="timezone" edition="2024a-150000.75.28.1" arch="x86_64">
<summary>Timezone</summary><source url="https://updates.suse.com/y" alias="repo-update"/>
</update>
</update-list>
</update-status>
</stream>
__PATCHES__
<?xml version='1.0'?>
<stream>
<update-status version="0.6">
<update-list>
<update kind="patch" name="SUSE-SLE-Module-Basesystem-15-SP6-2024-1234" edition="1" arch="noarch" status="needed" category="security" severity="important">
<summary>Security update for openssl-3</summary><source url="https://updates.suse.com/x" alias="SLE-Module-Basesystem-Updates"/>
</update>
</update-list>
</update-status>
</stream>
__INSTALLED__
timezone.x86_64 2023c-150000.75.23.1
"""


def by_name(updates):
    return {u["package"]: u for u in updates}


def test_parse_probe_and_family():
    info = distros.parse_probe('NAME="Rocky Linux"\nID="rocky"\nID_LIKE="rhel centos fedora"\n'
                               'VERSION_ID="9.4"\nPRETTY_NAME="Rocky Linux 9.4 (Blue Onyx)"\n'
                               "__KERNEL__=5.14.0-427.el9.x86_64\n__ARCH__=x86_64\n__UPTIME__=93784\n")
    assert info["os_name"] == "Rocky Linux 9.4 (Blue Onyx)"
    assert info["uptime_seconds"] == 93784
    assert distros.detect_family(info["os_id"], info["id_like"]) == "dnf"
    assert distros.detect_family("ubuntu", ["debian"]) == "apt"
    assert distros.detect_family("pop", ["ubuntu", "debian"]) == "apt"
    assert distros.detect_family("opensuse-leap", ["suse", "opensuse"]) == "zypper"
    assert distros.detect_family("sles", []) == "zypper"
    with pytest.raises(distros.UnsupportedOS):
        distros.detect_family("alpine", [])


def test_apt_parse():
    ups = by_name(distros.AptAdapter().parse_scan(APT_OUTPUT))
    assert set(ups) == {"libssl3", "tzdata", "linux-image-6.1.0-18-amd64"}
    assert ups["libssl3"]["security"] == 1
    assert ups["libssl3"]["current_version"] == "3.0.2-0ubuntu1.10"
    assert ups["libssl3"]["new_version"] == "3.0.2-0ubuntu1.12"
    assert ups["libssl3"]["arch"] == "amd64"
    assert ups["tzdata"]["security"] == 0
    assert ups["linux-image-6.1.0-18-amd64"]["current_version"] == ""
    assert ups["linux-image-6.1.0-18-amd64"]["security"] == 1


def test_dnf_parse():
    ups = by_name(distros.DnfAdapter().parse_scan(DNF_OUTPUT))
    assert set(ups) == {"openssl", "openssl-libs", "a-very-long-package-name-that-wraps", "tzdata"}
    assert ups["openssl"]["security"] == 1
    assert ups["openssl"]["advisory"] == "RHSA-2024:1234"
    assert ups["openssl"]["current_version"] == "3.0.7-25.el9"
    assert ups["openssl"]["new_version"] == "1:3.0.7-27.el9"
    assert ups["tzdata"]["security"] == 0
    assert ups["a-very-long-package-name-that-wraps"]["repo"] == "appstream"


def test_dnf5_security_format():
    ups = by_name(distros.DnfAdapter().parse_scan(DNF5_SECURITY))
    assert ups["openssl"]["advisory"] == "FEDORA-2024-abc123"


def test_dnf_check_update_failure_raises():
    with pytest.raises(RuntimeError, match="exit 1"):
        distros.DnfAdapter().parse_scan("__UPDATES__\nError: Failed to download metadata\n__RC=1\n__INSTALLED__\n")


def test_zypper_parse():
    ups = by_name(distros.ZypperAdapter().parse_scan(ZYPPER_OUTPUT))
    assert ups["libopenssl3"]["current_version"] == "3.1.4-150600.5.3.1"
    assert ups["libopenssl3"]["repo"] == "SLE-Module-Basesystem-Updates"
    assert ups["timezone"]["current_version"] == "2023c-150000.75.23.1"
    patch = ups["SUSE-SLE-Module-Basesystem-15-SP6-2024-1234"]
    assert patch["kind"] == "patch" and patch["security"] == 1 and patch["advisory"] == "important"


def test_zypper_rejects_dtd():
    evil = '__UPDATES__\n<stream><!DOCTYPE x [<!ENTITY a "b">]><update-list/></stream>\n'
    with pytest.raises(RuntimeError):
        distros.ZypperAdapter().parse_scan(evil)


def test_patch_scripts_quote_and_validate():
    script = distros.AptAdapter().patch_script("packages", ["libssl3", "openssl"], [])
    assert "install --only-upgrade libssl3 openssl" in script
    assert "full-upgrade" in distros.AptAdapter().patch_script("all", [], [])
    assert "--security" in distros.DnfAdapter().patch_script("security", [], [])
    assert "z dup" in distros.ZypperAdapter("opensuse-tumbleweed").patch_script("all", [], [])
    assert "z update" in distros.ZypperAdapter("sles").patch_script("all", [], [])
    zp = distros.ZypperAdapter().patch_script("packages", ["vim"], ["SUSE-2024-1"])
    assert "install -t patch" in zp and "update --auto-agree-with-licenses vim" in zp
    with pytest.raises(ValueError):
        distros.AptAdapter().patch_script("packages", ["openssl; rm -rf /"], [])
    with pytest.raises(ValueError):
        distros.DnfAdapter().patch_script("packages", ["-y"], [])
