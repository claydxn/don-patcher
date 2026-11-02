# don-patcher

don-patcher is a self-hosted web app for monitoring and patching Linux servers. It is **agentless**: it connects to each host over SSH with its own key, so you install nothing on the servers you manage.

| Family | Distributions | Scan | Security detection | Patch |
|---|---|---|---|---|
| **apt** | Debian, Ubuntu, Proxmox VE, derivatives | `apt-get -s dist-upgrade` | packages from `*-security` repos | `apt-get full-upgrade`, or `install --only-upgrade <pkgs>` |
| **dnf** | RHEL, Rocky, Alma, CentOS Stream, Oracle, Fedora, Amazon Linux (falls back to `yum`) | `check-update` + `updateinfo` | advisories (RHSA/ALSA/FEDORA…) | `dnf upgrade [--security]` |
| **zypper** | SLES, openSUSE Leap, Tumbleweed | `list-updates` + `list-patches` (XML) | security-category patches | `zypper update` / `dup` (Tumbleweed) / `patch --category security` |

## Features

- **Dashboard:** every host's OS, kernel, pending update count, security count, reboot-required flag and last scan, with grouping and filtering.
- **Host view:** each pending package with installed and available versions, repository and advisory.
- **One-click patching:** patch all updates, security only, or selected packages. You can patch one host or many at once. The reboot options are never, if required, or always. After a reboot, don-patcher waits for the host to come back and re-scans it.
- **Live job logs:** package-manager output streams into the browser. Job history is kept for 90 days.
- **Scheduled scans:** every 6 hours by default.
- **Security:**
  - Each host's SSH key is pinned on first use and checked on every later connection.
  - The app has a login, with scrypt password hashing and login rate limiting.
  - The session cookie is SameSite=strict, and there's CSRF protection.
  - A strict CSP is set.
  - Package names are validated before they reach a shell.
  - The web service runs as an unprivileged user.

## Deploy as an LXC container on Proxmox

1. Copy this folder to your Proxmox host, for example from Windows:
   ```bash
   scp -r don-patcher root@<proxmox-ip>:/root/
   ```
2. On the Proxmox host, as root:
   ```bash
   cd /root/don-patcher && bash deploy/proxmox-create-lxc.sh
   ```
   The script:
   - creates an unprivileged Debian 13 container (falling back to Debian 12) with 2 cores, 1 GB RAM and an 8 GB disk, using DHCP on `vmbr0`;
   - installs don-patcher and starts it on HTTPS port **8443** with a self-signed certificate;
   - prints the URL, the initial `admin` password and the SSH public key.

   Override the defaults with environment variables:
   ```bash
   CTID=150 IP=192.168.1.50/24 GW=192.168.1.1 STORAGE=local-zfs VLAN=20 bash deploy/proxmox-create-lxc.sh
   ```
3. Open `https://<container-ip>:8443` and log in. Change the password under **Settings**.

**Upgrading:** copy the new sources to the Proxmox host and run `bash deploy/proxmox-update-lxc.sh <CTID>`. The data in `/var/lib/don-patcher` is kept.

**Other machines:** `deploy/install.sh` works on any Debian or Ubuntu machine or VM.

## Adding hosts

1. Under **Settings**, copy the SSH public key. On each server, add it to the SSH user's `~/.ssh/authorized_keys` (a ready-made one-liner is shown there).
2. Use `root`, or a dedicated user with passwordless sudo:
   ```bash
   useradd -m don-patcher
   echo 'don-patcher ALL=(root) NOPASSWD: ALL' > /etc/sudoers.d/don-patcher
   chmod 440 /etc/sudoers.d/don-patcher
   ```
3. Click **+ Add host** on the dashboard. don-patcher scans the host straight away.

The container needs SSH access (TCP 22, or your custom port) to every managed host. If don-patcher reports a host-key mismatch, someone may be intercepting the connection, or the host may have been rebuilt. Use **Forget host key** only once you know which it is.

## Configuration

Settings live in `/etc/don-patcher.env` inside the container. Restart with `systemctl restart don-patcher` after changing them.

| Variable | Default | Meaning |
|---|---|---|
| `DON_PATCHER_PORT` | `8443` | HTTPS port |
| `DON_PATCHER_SCAN_INTERVAL_HOURS` | `6` | Automatic scan interval (`0` = off) |
| `DON_PATCHER_MAX_PARALLEL` | `5` | Hosts processed concurrently |
| `DON_PATCHER_PATCH_TIMEOUT` | `3600` | Maximum seconds for a patch run |
| `DON_PATCHER_REBOOT_WAIT` | `600` | Seconds to wait for a host to return after reboot |
| `DON_PATCHER_JOB_RETENTION_DAYS` | `90` | Job history retention |
| `DON_PATCHER_ADMIN_PASSWORD` | random | Initial admin password (first start only) |

To use a real certificate, replace `/var/lib/don-patcher/tls.crt` and `tls.key` (owned by the `don-patcher` user), then restart.

**Logs:** `journalctl -u don-patcher -f`

## Development

```bash
py -m venv .venv
.venv\Scripts\pip install -r requirements.txt pytest httpx
.venv\Scripts\python -m pytest -q
.venv\Scripts\python run_dev.py
```

`run_dev.py` serves plain HTTP at http://127.0.0.1:8080. The login is `admin` / `admin-dev-password`, and data goes in `./data`.

## Notes and limitations

- **apt security-only mode:** apt has no native security-only switch. don-patcher upgrades exactly the packages that the last scan found in `*-security` repositories, which can pull in their dependencies too.
- **SUSE:** security fixes appear as *patches* rather than per-package flags. Tumbleweed has no patches, so use **Patch all** there (it runs `zypper dup`).
- **Patching the Proxmox host:** don-patcher can patch Proxmox VE hosts, using `full-upgrade` as Proxmox recommends. Don't set a PVE node to reboot automatically while the don-patcher container is running on it.
- **Single user:** there is one admin account and no role separation.
