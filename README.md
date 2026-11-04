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
- **Patch schedules:** keep hosts up to date automatically. On the **Schedules** page, pick weekdays, a time and a time zone (daylight saving is handled), then pick the hosts: all of them, a group, or specific ones. Choose security-only or all package updates, and the reboot behaviour.
  - **Each run** scans first and skips hosts with nothing to install.
  - **Snapshots:** a run can take a Proxmox snapshot of each matched guest first, keeping only the newest N `auto-patch-*` snapshots.
  - **Never release upgrades:** schedules only apply package updates.
  - **Reboot safety:** a schedule never reboots a Proxmox VE node (that would stop its guests) or the host don-patcher runs on. Both are still patched.
  - **Missed runs:** a run missed while don-patcher was down is skipped if it's more than an hour late.
  - **Run now** triggers a schedule immediately. Each host page shows which schedule covers it.
- **Release tracking:** flags hosts whose OS release is end of life, nearing end of life (within 90 days), or has a newer major release (Ubuntu LTS hosts are compared with the next LTS). It also recognises Proxmox VE nodes. Lifecycle data comes from [endoflife.date](https://endoflife.date), refreshed daily, so the container needs outbound HTTPS.
- **One-click release upgrades (at your own risk):** from the host page, upgrade one release at a time. To confirm, you type the host name.

  | Distro | Method |
  |---|---|
  | Ubuntu | `do-release-upgrade`. End-of-life releases are switched to old-releases first, and LTS hosts go to the next LTS. |
  | Debian | Rewrites the APT codename, then does a minimal upgrade followed by a full upgrade. APT sources are backed up to `/root/don-patcher-apt-backup-*`. |
  | Fedora | `dnf system-upgrade`, with up to two releases per jump. It reboots to apply. |
  | openSUSE Leap | Minor versions only, e.g. 15.5 → 15.6. |

  Proxmox VE, RHEL-family and SLES hosts show the recommended manual tool instead. Take a snapshot first. If the host runs in a Proxmox guest, the upgrade dialog can take that snapshot for you.
- **Vulnerability (CVE) tracking:** every scan records each host's installed packages. don-patcher checks them against [OSV.dev](https://osv.dev) for that host's exact distro release, then re-checks daily so newly published CVEs appear between scans.
  - **CVEs tab:** live and resolved vulnerabilities, grouped by CVE across hosts. Each shows severity (CVSS v3 score, or the distro's own rating), whether a fixed package is available, the affected hosts with their installed and fixed versions, and when it was first seen.
  - **Exploited flag:** anything on CISA's [Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) list is flagged, including ransomware use, and sorted to the top.
  - **One-click fix:** a CVE with a fixed package available gets a **Fix** button, on one host or every affected host. It upgrades only the affected packages (on Debian and Ubuntu, every installed package built from the affected source package), with your choice of reboot. It then re-scans and reports whether the CVE is resolved. If the fixed version isn't in the host's repositories yet (for example, Ubuntu Pro-only fixes), the job log says so.
  - **Auto-fix for exploited CVEs:** on by default. Every 5 minutes, any live CVE on CISA's known-exploited list that has a fixed package available is fixed automatically on every affected host, the same way as the Fix button. Configure it on the CVEs tab:
    - **Reboot:** none by default. Proxmox nodes and the host don-patcher runs on are never rebooted automatically.
    - **Proxmox snapshot:** optionally taken first.
    - **Retries:** a fix that didn't resolve the CVE is retried after 24 hours.
  - **History:** when a patch removes a vulnerability, it moves to **Resolved** with the date, rather than disappearing.
  - **Host pages:** each one shows its top live CVEs.
  - **Coverage:**
    - **Checked:** Ubuntu LTS and current interim releases, Debian, Rocky Linux, AlmaLinux and openSUSE Leap/Tumbleweed.
    - **Proxmox VE nodes:** checked for their Debian base packages only.
    - **End-of-life releases:** OSV drops them, so they're shown as "no data", with a warning to treat them as vulnerable.
    - **Not checked yet:** RHEL, CentOS Stream, Fedora, Oracle, Amazon Linux and SLES are listed as unsupported.
  - **Negligible CVEs:** ones the distro rates as negligible or unimportant are hidden by default.
- **Proxmox backups:** add a Proxmox VE node as a host, with SSH user `root`, and the **Backups** page appears for it. It reads data with `pvesh`, so no API token is needed, and it covers the whole cluster.
  - **Backup jobs:** schedule, next run, guests, storage, mode and retention.
  - **Guests:** every guest's newest backup, how old it is and its size. Each guest's status is one of *OK*, *Stale*, *Failed* (taken from the vzdump task logs), *Verify failed* (PBS), *Never backed up* or *Not scheduled*, plus a flag for guests that aren't in any backup job.
    - **Stale** uses the schedule of the enabled job that backs the guest up. A guest is stale after one full interval plus 25% slack, with at least 12 hours of slack. That means 36 h for a daily job, about 9 days for `sun 03:00`, and about 3¾ days for `mon..fri`. If several jobs cover a guest, the most frequent one counts. If a schedule can't be read, the finest retention unit decides (`keep-daily` means daily, `keep-weekly` means weekly).
    - **Not scheduled** means a guest has backups but no enabled job covers it. Kept backups, such as archives of retired guests, are never flagged as stale.
  - **Storage:** usage per backup storage.
  - **Recent runs:** each vzdump run with its full log.
  - **Actions:** back up now, take, delete or roll back snapshots (rolling back asks you to type the guest ID), and delete individual backups (protected backups are refused).
  - **Linked hosts:** managed hosts are matched to their Proxmox guest by IP or name. Their host page shows the guest's snapshots.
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

### Upgrading

Inside the container:
```bash
cd /root/don-patcher && git pull && bash deploy/install.sh
```
Or, from the Proxmox host: `bash deploy/proxmox-update-lxc.sh <CTID>`.

Upgrades replace only the application code in `/opt/don-patcher`. Everything you've set up is kept, because it lives outside the git checkout:

| What | Where |
|---|---|
| Users and passwords, hosts, pending updates, job history | `/var/lib/don-patcher/don_patcher.db` |
| don-patcher's SSH key and pinned host keys | `/var/lib/don-patcher/id_ed25519*` (host keys are in the database) |
| Session secret and TLS certificate | `/var/lib/don-patcher/secret.key`, `tls.crt`, `tls.key` |
| Settings | `/etc/don-patcher.env` (only created if missing) |

The admin account is only created when the database has no users, so a changed password is never reset. Before each upgrade, the installer also saves a copy of the database to `/var/lib/don-patcher/backups/` and keeps the 10 most recent. To roll back:
```bash
systemctl stop don-patcher
cp /var/lib/don-patcher/backups/don_patcher-<timestamp>.db /var/lib/don-patcher/don_patcher.db
rm -f /var/lib/don-patcher/don_patcher.db-wal /var/lib/don-patcher/don_patcher.db-shm
chown don-patcher: /var/lib/don-patcher/don_patcher.db && systemctl start don-patcher
```
For full protection, include the container in your Proxmox backup jobs, or take a snapshot (`pct snapshot <CTID> pre-upgrade`) before upgrading.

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
| `DON_PATCHER_BACKUP_MAX_AGE_HOURS` | `36` | *Stale* threshold used only when a guest's job schedule and retention can't be read |
| `DON_PATCHER_BACKUP_REFRESH_MINUTES` | `15` | How often backup and snapshot data is re-read from Proxmox |
| `DON_PATCHER_CVE_ENABLED` | `true` | Check installed packages against OSV.dev and CISA KEV (needs outbound HTTPS) |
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
