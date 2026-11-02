import asyncio
import os
import shlex
from collections.abc import Callable
from contextlib import asynccontextmanager
from pathlib import Path

import asyncssh

from . import config, db


class SSHError(Exception):
    pass


def ensure_client_key() -> None:
    if config.SSH_KEY_PATH.exists():
        return
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    key = asyncssh.generate_private_key("ssh-ed25519", comment="don-patcher")
    key.write_private_key(str(config.SSH_KEY_PATH))
    key.write_public_key(str(config.SSH_KEY_PATH) + ".pub")
    os.chmod(config.SSH_KEY_PATH, 0o600)


def public_key() -> str:
    return Path(str(config.SSH_KEY_PATH) + ".pub").read_text().strip()


async def connect(host: dict) -> tuple[asyncssh.SSHClientConnection, str]:
    """Open an SSH connection, verifying the stored host key if there is one.

    Returns the connection and the server's host key (OpenSSH format) so the
    caller can pin it on first contact (trust on first use).
    """
    known_hosts = None
    if host.get("host_key"):
        known_hosts = ([asyncssh.import_public_key(host["host_key"])], [], [])
    try:
        conn = await asyncio.wait_for(
            asyncssh.connect(
                host["address"],
                port=host["port"],
                username=host["username"],
                client_keys=[str(config.SSH_KEY_PATH)],
                known_hosts=known_hosts,
                agent_path=None,
                keepalive_interval=30,
            ),
            timeout=config.SSH_CONNECT_TIMEOUT,
        )
    except asyncssh.HostKeyNotVerifiable as exc:
        raise SSHError(
            "Host key does not match the pinned key. If the host was rebuilt, use "
            "'Forget host key' and scan again; otherwise investigate before trusting it."
        ) from exc
    except asyncssh.PermissionDenied as exc:
        raise SSHError(f"SSH authentication failed for {host['username']}@{host['address']}: "
                       "is the don-patcher public key in authorized_keys?") from exc
    except (OSError, asyncio.TimeoutError, asyncssh.Error) as exc:
        detail = str(exc) or ("timed out" if isinstance(exc, asyncio.TimeoutError) else type(exc).__name__)
        raise SSHError(f"Cannot connect to {host['address']}:{host['port']}: {detail}") from exc
    key = conn.get_server_host_key()
    key_str = key.export_public_key().decode().strip() if key else ""
    return conn, key_str


@asynccontextmanager
async def session(host: dict):
    """Connect to a host, pinning its SSH host key on first contact."""
    conn, key = await connect(host)
    try:
        if not host.get("host_key") and key:
            db.execute("UPDATE hosts SET host_key = ? WHERE id = ?", (key, host["id"]))
            host["host_key"] = key
        yield conn
    finally:
        conn.close()
        await conn.wait_closed()


def build_command(script: str, *, root: bool, user: str) -> str:
    cmd = "sh -c " + shlex.quote(script)
    if root and user != "root":
        # Requires passwordless sudo; -n makes it fail fast instead of hanging on a prompt.
        cmd = "sudo -n " + cmd
    return cmd


async def run(conn, script: str, *, root: bool, user: str, timeout: float,
              on_output: Callable[[str], None] | None = None) -> tuple[int, str, str]:
    """Run a shell script remotely. Returns (exit_code, stdout, stderr).

    With on_output, stderr is merged into stdout and streamed line by line.
    """
    cmd = build_command(script, root=root, user=user)
    if on_output is None:
        result = await asyncio.wait_for(conn.run(cmd, check=False, errors="replace"), timeout)
        code = result.exit_status if result.exit_status is not None else -1
        return code, result.stdout or "", result.stderr or ""

    proc = await conn.create_process(cmd, stderr=asyncssh.STDOUT, errors="replace")
    chunks: list[str] = []

    async def pump():
        async for line in proc.stdout:
            chunks.append(line)
            on_output(line)
        await proc.wait()

    try:
        await asyncio.wait_for(pump(), timeout)
    except asyncio.TimeoutError:
        proc.kill()
        raise SSHError(f"Command timed out after {int(timeout)}s")
    code = proc.exit_status if proc.exit_status is not None else -1
    return code, "".join(chunks), ""


def sudo_hint(stderr: str) -> str | None:
    if "sudo:" in stderr and ("password is required" in stderr or "a terminal is required" in stderr):
        return "sudo requires a password; configure NOPASSWD sudo for the don-patcher user (see README)."
    return None
