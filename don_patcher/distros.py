"""Per-distribution knowledge: how to detect, scan, patch and check for reboots.

Three families are supported:
  apt    - Debian, Ubuntu, Proxmox VE and derivatives
  dnf    - RHEL, Rocky, AlmaLinux, CentOS Stream, Oracle Linux, Fedora, Amazon Linux (falls back to yum)
  zypper - SUSE Linux Enterprise, openSUSE Leap and Tumbleweed
"""

import re
import shlex
import xml.etree.ElementTree as ET

# Probe run without root to identify the host.
OS_PROBE = r"""
cat /etc/os-release 2>/dev/null
echo "__KERNEL__=$(uname -r)"
echo "__ARCH__=$(uname -m)"
echo "__UPTIME__=$(cut -d. -f1 /proc/uptime 2>/dev/null)"
echo "__VIRT__=$(systemd-detect-virt 2>/dev/null)"
command -v pveversion >/dev/null 2>&1 && echo "__PVE__=$(pveversion 2>/dev/null)"
true
"""

# Detach the reboot so the SSH command returns before the connection drops.
REBOOT_SCRIPT = "nohup sh -c 'sleep 3; systemctl reboot || /sbin/reboot' </dev/null >/dev/null 2>&1 &"

_PKG_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_:@~-]*$")
_RPM_ARCHES = {"x86_64", "aarch64", "noarch", "i686", "i386", "ppc64le", "s390x", "armv7hl", "riscv64"}


class UnsupportedOS(Exception):
    pass


def validate_names(names: list[str]) -> list[str]:
    bad = [n for n in names if not _PKG_NAME.match(n)]
    if bad:
        raise ValueError(f"Invalid package name(s): {', '.join(bad[:5])}")
    return names


def _quote_all(names: list[str]) -> str:
    return " ".join(shlex.quote(n) for n in validate_names(names))


def parse_probe(text: str) -> dict:
    info: dict[str, str] = {}
    for line in text.splitlines():
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        info[key.strip()] = value.strip().strip('"').strip("'")
    uptime = info.get("__UPTIME__", "")
    os_id = info.get("ID", "").lower()
    os_name = info.get("PRETTY_NAME") or info.get("NAME") or "Unknown"
    release_product, release_version = os_id, info.get("VERSION_ID", "")
    # pveversion prints e.g. "pve-manager/8.2.4/faa83925c9641325 (running kernel: 6.8.12-1-pve)"
    pve = re.match(r"pve-manager/([\d.]+)", info.get("__PVE__", ""))
    if pve:
        release_product, release_version = "proxmox-ve", pve.group(1)
        os_name = f"Proxmox VE {pve.group(1)} ({os_name})"
    virt = info.get("__VIRT__", "")
    return {
        "os_id": os_id,
        "id_like": info.get("ID_LIKE", "").lower().split(),
        "os_name": os_name,
        "os_version": info.get("VERSION_ID", ""),
        "kernel": info.get("__KERNEL__", ""),
        "arch": info.get("__ARCH__", ""),
        "uptime_seconds": int(uptime) if uptime.isdigit() else None,
        "virt": "" if virt == "none" else virt,
        "release_product": release_product,
        "release_version": release_version,
    }


def detect_family(os_id: str, id_like: list[str]) -> str:
    ids = [os_id, *id_like]
    if any(i in ("debian", "ubuntu") for i in ids):
        return "apt"
    if any(i in ("rhel", "fedora", "centos", "rocky", "almalinux", "ol", "amzn") for i in ids):
        return "dnf"
    if any(i.startswith(("suse", "opensuse", "sles", "sled")) for i in ids):
        return "zypper"
    raise UnsupportedOS(f"Unsupported distribution '{os_id}' (ID_LIKE: {' '.join(id_like) or 'none'})")


def _split_sections(text: str) -> dict[str, str]:
    """Split output on '__NAME__' marker lines into a dict of section texts."""
    sections: dict[str, list[str]] = {"": []}
    current = ""
    for line in text.splitlines():
        m = re.fullmatch(r"__([A-Z]+)__", line.strip())
        if m:
            current = m.group(1)
            sections.setdefault(current, [])
        else:
            sections[current].append(line)
    return {k: "\n".join(v) for k, v in sections.items()}


def _parse_rpm_installed(text: str) -> dict[tuple[str, str], str]:
    installed = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and "." in parts[0]:
            name, arch = parts[0].rsplit(".", 1)
            installed[(name, arch)] = parts[1]
    return installed


def _parse_nevra(token: str) -> tuple[str, str, str] | None:
    """'openssl-1:3.0.7-27.el9.x86_64' -> ('openssl', '1:3.0.7-27.el9', 'x86_64')."""
    if "." not in token:
        return None
    base, arch = token.rsplit(".", 1)
    if arch not in _RPM_ARCHES:
        return None
    parts = base.rsplit("-", 2)
    if len(parts) != 3:
        return None
    name, version, release = parts
    return name, f"{version}-{release}", arch


def _section_rc(section: str) -> int | None:
    m = re.search(r"__RC=(\d+)", section)
    return int(m.group(1)) if m else None


class Adapter:
    family = ""

    def __init__(self, os_id: str = ""):
        self.os_id = os_id

    def scan_script(self) -> str:
        raise NotImplementedError

    def parse_scan(self, output: str) -> list[dict]:
        raise NotImplementedError

    def reboot_script(self) -> str:
        raise NotImplementedError

    # Installed packages named the way vulnerability databases name them (RPM names here,
    # Debian source packages for apt).
    def inventory_script(self) -> str:
        return "rpm -qa --qf '%{NAME}\\t%{EPOCHNUM}\\t%{VERSION}-%{RELEASE}\\n' 2>/dev/null"

    def parse_inventory(self, output: str) -> list[tuple[str, str]]:
        packages = set()
        for line in output.splitlines():
            parts = line.split("\t")
            if len(parts) != 3 or parts[0] == "gpg-pubkey":
                continue
            name, epoch, version = parts
            packages.add((name, f"{epoch}:{version}" if epoch not in ("", "0", "(none)") else version))
        return sorted(packages)

    def patch_script(self, mode: str, packages: list[str], patches: list[str]) -> str:
        raise NotImplementedError

    def fix_script(self, packages: list[str]) -> str:
        """Upgrade the packages a vulnerability finding names (inventory names, see above)."""
        return self.patch_script("packages", packages, [])

    def release_upgrade_script(self, plan: dict) -> tuple[str, str | None]:
        """Return (upgrade script, reboot script that must follow it or None)."""
        raise UnsupportedOS(f"No release upgrade path for {plan.get('product')}")


_RELEASE = re.compile(r"^[0-9][0-9.]*$")
_CODENAME = re.compile(r"^[a-z]+$")

_APT_PREAMBLE = (
    "set -e\n"
    "export LC_ALL=C DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a APT_LISTCHANGES_FRONTEND=none\n"
    'OPTS="-y -o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold"\n'
    'BACKUP="/root/don-patcher-apt-backup-$(date +%Y%m%d-%H%M%S)"\n'
    'mkdir -p "$BACKUP" && cp -a /etc/apt/sources.list /etc/apt/sources.list.d "$BACKUP"/ 2>/dev/null || true\n'
    'echo ">>> APT sources backed up to $BACKUP"\n'
    'SOURCES="/etc/apt/sources.list $(ls /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources 2>/dev/null || true)"\n'
    ". /etc/os-release; BEFORE=\"$VERSION_ID\"\n"
)

_APT_VERIFY = (
    '. /etc/os-release\n'
    'if [ "$VERSION_ID" = "$BEFORE" ]; then echo ">>> Release is unchanged ($PRETTY_NAME)"; exit 1; fi\n'
    'echo ">>> Upgraded to $PRETTY_NAME"\n'
)


class AptAdapter(Adapter):
    family = "apt"

    # Inst libssl3 [3.0.2-0ubuntu1.10] (3.0.2-0ubuntu1.12 Ubuntu:22.04/jammy-updates, Ubuntu:22.04/jammy-security [amd64])
    _INST = re.compile(r"^Inst (\S+)(?: \[([^\]]*)\])? \((\S+) (.*?)(?: \[([^\]]+)\])?\)")

    def scan_script(self) -> str:
        return (
            "export LC_ALL=C DEBIAN_FRONTEND=noninteractive\n"
            "if ! out=$(apt-get update -q 2>&1); then\n"
            "  echo 'WARNING: apt-get update failed; results may be stale' >&2\n"
            "  echo \"$out\" | grep -E '^(E|W): ' | head -n 5 | sed 's/^/WARNING: /' >&2\n"
            "fi\n"
            "apt-get -s -o Debug::NoLocking=1 dist-upgrade\n"
        )

    def parse_scan(self, output: str) -> list[dict]:
        updates = []
        for line in output.splitlines():
            m = self._INST.match(line)
            if not m:
                continue
            name, current, new, repos, arch = m.groups()
            updates.append({
                "kind": "package",
                "package": name,
                "arch": arch or "",
                "current_version": current or "",
                "new_version": new,
                "repo": repos.strip(),
                "security": int("security" in repos.lower()),
                "advisory": "",
            })
        return updates

    def reboot_script(self) -> str:
        return "if [ -f /var/run/reboot-required ]; then echo yes; else echo no; fi"

    def inventory_script(self) -> str:
        # Debian/Ubuntu security data is keyed by source package and source version.
        return "dpkg-query -W -f='${db:Status-Abbrev}\\t${source:Package}\\t${source:Version}\\n' 2>/dev/null"

    def parse_inventory(self, output: str) -> list[tuple[str, str]]:
        packages = set()
        for line in output.splitlines():
            parts = line.split("\t")
            if len(parts) == 3 and parts[0].startswith("ii") and parts[1] and parts[2]:
                packages.add((parts[1], parts[2]))
        return sorted(packages)

    _PATCH_HEAD = (
        "set -e\n"
        "export LC_ALL=C DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a\n"
        'OPTS="-y -o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold"\n'
        "apt-get update\n"
    )

    def patch_script(self, mode: str, packages: list[str], patches: list[str]) -> str:
        script = self._PATCH_HEAD
        if mode == "all":
            # full-upgrade (not plain upgrade) so new kernels and Proxmox VE updates install correctly.
            return script + "apt-get $OPTS full-upgrade\n"
        return script + f"apt-get $OPTS install --only-upgrade {_quote_all(packages)}\n"

    def fix_script(self, packages: list[str]) -> str:
        # Findings name source packages (openssl); upgrade every installed binary built from them (libssl3, openssl).
        return self._PATCH_HEAD + (
            f'SRCS=" {" ".join(validate_names(packages))} "\n'
            "PKGS=$(dpkg-query -W -f='${db:Status-Abbrev}\\t${binary:Package}\\t${source:Package}\\n' 2>/dev/null"
            " | awk -F'\\t' -v s=\"$SRCS\" '$1 ~ /^ii/ && index(s, \" \" $3 \" \") {print $2}')\n"
            'if [ -z "$PKGS" ]; then echo "None of the affected packages are installed any more."; exit 0; fi\n'
            'echo "Upgrading:" $PKGS\n'
            "apt-get $OPTS install --only-upgrade $PKGS\n"
        )

    def release_upgrade_script(self, plan: dict) -> tuple[str, str | None]:
        if plan["product"] == "ubuntu":
            return _APT_PREAMBLE + (
                # End-of-life releases move to old-releases.ubuntu.com; point APT there if the archive is gone.
                'if ! apt-get update; then\n'
                '  echo ">>> Archive unavailable; switching sources to old-releases.ubuntu.com (end-of-life release)"\n'
                "  for f in $SOURCES; do sed -i -E "
                "'s#https?://([a-z]{2}\\.)?archive\\.ubuntu\\.com#http://old-releases.ubuntu.com#g; "
                "s#https?://security\\.ubuntu\\.com#http://old-releases.ubuntu.com#g' \"$f\"; done\n"
                "  apt-get update\n"
                "fi\n"
                'echo ">>> Bringing the current release fully up to date"\n'
                "apt-get $OPTS full-upgrade\n"
                "apt-get $OPTS install update-manager-core\n"
                "[ -f /etc/update-manager/release-upgrades ] && "
                "sed -i 's/^Prompt=never/Prompt=normal/' /etc/update-manager/release-upgrades\n"
                'echo ">>> Running do-release-upgrade"\n'
                "do-release-upgrade -f DistUpgradeViewNonInteractive\n"
            ) + _APT_VERIFY, None

        if plan["product"] == "debian":
            codename = plan.get("codename") or ""
            if not _CODENAME.match(codename):
                raise ValueError(f"Invalid target codename {codename!r}")
            return _APT_PREAMBLE + (
                f"NEW={codename}\n"
                'OLD="$VERSION_CODENAME"\n'
                '[ -n "$OLD" ] || { echo "Cannot determine the current codename"; exit 1; }\n'
                '[ "$OLD" != "$NEW" ] || { echo "Already on $NEW"; exit 1; }\n'
                'echo ">>> Bringing $OLD fully up to date"\n'
                "apt-get update\n"
                "apt-get $OPTS full-upgrade\n"
                'echo ">>> Switching APT sources from $OLD to $NEW"\n'
                'for f in $SOURCES; do sed -i -E "s/\\b${OLD}\\b/${NEW}/g" "$f"; done\n'
                "apt-get update\n"
                'echo ">>> Minimal upgrade"\n'
                "apt-get $OPTS upgrade --without-new-pkgs\n"
                'echo ">>> Full upgrade"\n'
                "apt-get $OPTS full-upgrade\n"
            ) + _APT_VERIFY, None

        return super().release_upgrade_script(plan)


class DnfAdapter(Adapter):
    family = "dnf"

    _PM = "PM=dnf; command -v dnf >/dev/null 2>&1 || PM=yum\n"

    def scan_script(self) -> str:
        return (
            "export LC_ALL=C\n" + self._PM +
            "echo __UPDATES__\n"
            "$PM -q check-update 2>&1; echo \"__RC=$?\"\n"
            "echo __SECURITY__\n"
            "$PM -q updateinfo list --security 2>/dev/null || $PM -q updateinfo list sec 2>/dev/null || true\n"
            "echo __INSTALLED__\n"
            "rpm -qa --qf '%{NAME}.%{ARCH} %{VERSION}-%{RELEASE}\\n'\n"
        )

    def parse_scan(self, output: str) -> list[dict]:
        sections = _split_sections(output)
        upd_text = sections.get("UPDATES", "")
        rc = _section_rc(upd_text)
        if rc not in (None, 0, 100):
            tail = "\n".join(l for l in upd_text.splitlines() if not l.startswith("__RC="))[-500:]
            raise RuntimeError(f"check-update failed (exit {rc}): {tail.strip()}")

        installed = _parse_rpm_installed(sections.get("INSTALLED", ""))
        security: dict[tuple[str, str], str] = {}
        for line in sections.get("SECURITY", "").splitlines():
            tokens = line.split()
            for tok in tokens[1:]:
                nevra = _parse_nevra(tok)
                if nevra:
                    security.setdefault((nevra[0], nevra[2]), tokens[0])
                    break

        updates = []
        pending: list[str] = []
        for line in upd_text.splitlines():
            if line.startswith("Obsoleting"):
                break
            tokens = pending + line.split()
            pending = []
            # yum/dnf wrap long package names onto their own line.
            if len(tokens) == 1 and "." in tokens[0]:
                pending = tokens
                continue
            if len(tokens) != 3 or "." not in tokens[0]:
                continue
            name, arch = tokens[0].rsplit(".", 1)
            if arch not in _RPM_ARCHES:
                continue
            advisory = security.get((name, arch), "")
            updates.append({
                "kind": "package",
                "package": name,
                "arch": arch,
                "current_version": installed.get((name, arch), ""),
                "new_version": tokens[1],
                "repo": tokens[2],
                "security": int(bool(advisory)),
                "advisory": advisory,
            })
        return updates

    def reboot_script(self) -> str:
        return (
            "if command -v needs-restarting >/dev/null 2>&1; then NR=needs-restarting\n"
            "elif dnf needs-restarting --help >/dev/null 2>&1; then NR='dnf needs-restarting'\n"
            "else echo unknown; exit 0; fi\n"
            "$NR -r >/dev/null 2>&1; if [ $? -eq 1 ]; then echo yes; else echo no; fi\n"
        )

    def patch_script(self, mode: str, packages: list[str], patches: list[str]) -> str:
        script = "set -e\nexport LC_ALL=C\n" + self._PM
        if mode == "all":
            return script + "$PM -y upgrade\n"
        if mode == "security":
            return script + "$PM -y upgrade --security\n"
        return script + f"$PM -y upgrade {_quote_all(packages)}\n"

    def release_upgrade_script(self, plan: dict) -> tuple[str, str | None]:
        if plan["product"] != "fedora":
            return super().release_upgrade_script(plan)
        target = plan["target"]
        if not _RELEASE.match(target):
            raise ValueError(f"Invalid target release {target!r}")
        script = (
            "set -e\nexport LC_ALL=C\n"
            'echo ">>> Bringing the current release fully up to date"\n'
            "dnf -y upgrade --refresh\n"
            "dnf system-upgrade --help >/dev/null 2>&1 || dnf -y install dnf-plugin-system-upgrade\n"
            f'echo ">>> Downloading Fedora {target}"\n'
            f"dnf -y system-upgrade download --releasever={target}\n"
            'echo ">>> Download complete; the upgrade is applied during the next reboot"\n'
        )
        # The offline upgrade runs during this reboot, so it is not optional.
        reboot = "nohup sh -c 'sleep 3; dnf -y system-upgrade reboot' </dev/null >/dev/null 2>&1 &"
        return script, reboot


class ZypperAdapter(Adapter):
    family = "zypper"

    # zypper exit codes 100-102 are informational; 103 means zypper updated itself and must run again.
    _RUN = (
        "export LC_ALL=C\n"
        "z() { zypper -n \"$@\"; rc=$?; if [ $rc -eq 103 ]; then zypper -n \"$@\"; rc=$?; fi\n"
        "      case $rc in 0|100|101|102) return 0;; *) return $rc;; esac; }\n"
    )

    def scan_script(self) -> str:
        return (
            "export LC_ALL=C\n"
            "zypper -n refresh >/dev/null 2>&1 || echo 'WARNING: zypper refresh failed; results may be stale' >&2\n"
            "echo __UPDATES__\n"
            "zypper -n --xmlout list-updates\n"
            "echo __PATCHES__\n"
            "zypper -n --xmlout list-patches --category security\n"
            "echo __INSTALLED__\n"
            "rpm -qa --qf '%{NAME}.%{ARCH} %{VERSION}-%{RELEASE}\\n'\n"
        )

    @staticmethod
    def _xml_updates(text: str) -> list[ET.Element]:
        start, end = text.find("<stream"), text.rfind("</stream>")
        if start < 0 or end < 0:
            return []
        body = text[start:end + len("</stream>")]
        if "<!DOCTYPE" in body or "<!ENTITY" in body:
            raise RuntimeError("Refusing to parse zypper XML containing DTD declarations")
        return ET.fromstring(body).iter("update")

    def parse_scan(self, output: str) -> list[dict]:
        sections = _split_sections(output)
        installed = _parse_rpm_installed(sections.get("INSTALLED", ""))
        updates = []
        for el in self._xml_updates(sections.get("UPDATES", "")):
            if el.get("kind", "package") != "package":
                continue
            name, arch = el.get("name", ""), el.get("arch", "")
            source = el.find("source")
            updates.append({
                "kind": "package",
                "package": name,
                "arch": arch,
                "current_version": el.get("edition-old") or installed.get((name, arch), ""),
                "new_version": el.get("edition", ""),
                "repo": source.get("alias", "") if source is not None else "",
                "security": 0,
                "advisory": "",
            })
        # SUSE ships security fixes as patches rather than tagging individual packages.
        for el in self._xml_updates(sections.get("PATCHES", "")):
            if el.get("kind") != "patch" or el.get("status", "needed") not in ("needed", ""):
                continue
            source = el.find("source")
            updates.append({
                "kind": "patch",
                "package": el.get("name", ""),
                "arch": el.get("arch", ""),
                "current_version": "",
                "new_version": el.get("edition", ""),
                "repo": source.get("alias", "") if source is not None else "",
                "security": 1,
                "advisory": el.get("severity", "") or "security",
            })
        return updates

    def reboot_script(self) -> str:
        return (
            "zypper needs-rebooting >/dev/null 2>&1; rc=$?\n"
            "if [ $rc -eq 102 ] || [ -f /run/reboot-needed ]; then echo yes; else echo no; fi\n"
        )

    def patch_script(self, mode: str, packages: list[str], patches: list[str]) -> str:
        script = self._RUN
        if mode == "all":
            verb = "dup" if self.os_id == "opensuse-tumbleweed" else "update"
            return script + f"z {verb} --auto-agree-with-licenses\n"
        if mode == "security":
            return script + "z patch --category security --auto-agree-with-licenses\n"
        lines = []
        if packages:
            lines.append(f"z update --auto-agree-with-licenses {_quote_all(packages)} || exit $?")
        if patches:
            lines.append(f"z install -t patch --auto-agree-with-licenses {_quote_all(patches)} || exit $?")
        return script + "\n".join(lines) + "\n"

    def release_upgrade_script(self, plan: dict) -> tuple[str, str | None]:
        if plan["product"] != "opensuse":
            return super().release_upgrade_script(plan)
        current, target = plan["current"], plan["target"]
        if not (_RELEASE.match(current) and _RELEASE.match(target)):
            raise ValueError("Invalid release version")
        return self._RUN + (
            'BACKUP="/root/don-patcher-zypp-backup-$(date +%Y%m%d-%H%M%S)"\n'
            'mkdir -p "$BACKUP" && cp -a /etc/zypp/repos.d "$BACKUP"/\n'
            'echo ">>> Repositories backed up to $BACKUP"\n'
            'echo ">>> Bringing the current release fully up to date"\n'
            "z update --auto-agree-with-licenses || exit $?\n"
            f"sed -i 's/{re.escape(current)}/{target}/g' /etc/zypp/repos.d/*.repo\n"
            f'echo ">>> Upgrading to openSUSE Leap {target}"\n'
            f"zypper -n --releasever={target} refresh || exit $?\n"
            f"z --releasever={target} dup --auto-agree-with-licenses --download-in-advance || exit $?\n"
            f'. /etc/os-release; [ "$VERSION_ID" = "{target}" ] || {{ echo ">>> Release is unchanged"; exit 1; }}\n'
            'echo ">>> Upgraded to $PRETTY_NAME"\n'
        ), None


ADAPTERS = {cls.family: cls for cls in (AptAdapter, DnfAdapter, ZypperAdapter)}


def adapter_for(family: str, os_id: str = "") -> Adapter:
    try:
        return ADAPTERS[family](os_id)
    except KeyError:
        raise UnsupportedOS(f"Unknown package family '{family}'") from None
