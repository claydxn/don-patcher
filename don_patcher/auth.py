import hashlib
import hmac
import logging
import os
import secrets

from . import config, db

log = logging.getLogger("don_patcher.auth")

_SCRYPT = dict(n=2**14, r=8, p=1)


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, **_SCRYPT)
    return f"scrypt${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, salt_hex, digest_hex = stored.split("$")
    except ValueError:
        return False
    if scheme != "scrypt":
        return False
    digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt_hex), **_SCRYPT)
    return hmac.compare_digest(digest.hex(), digest_hex)


def secret_key() -> str:
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    if not config.SECRET_FILE.exists():
        config.SECRET_FILE.write_text(secrets.token_hex(32))
        os.chmod(config.SECRET_FILE, 0o600)
    return config.SECRET_FILE.read_text().strip()


def ensure_admin() -> None:
    """Create the initial 'admin' account on first start."""
    if db.one("SELECT id FROM users LIMIT 1"):
        return
    password = os.environ.get("DON_PATCHER_ADMIN_PASSWORD") or secrets.token_urlsafe(12)
    db.execute("INSERT INTO users(username, pw_hash) VALUES (?, ?)", ("admin", hash_password(password)))
    if not os.environ.get("DON_PATCHER_ADMIN_PASSWORD"):
        config.INITIAL_PASSWORD_FILE.write_text(password + "\n")
        os.chmod(config.INITIAL_PASSWORD_FILE, 0o600)
        log.warning("Created user 'admin'; initial password written to %s", config.INITIAL_PASSWORD_FILE)


def authenticate(username: str, password: str) -> dict | None:
    user = db.one("SELECT * FROM users WHERE username = ?", (username,))
    if user and verify_password(password, user["pw_hash"]):
        return user
    # Spend comparable time on unknown users to avoid leaking which names exist.
    if not user:
        hash_password(password)
    return None


def change_password(username: str, new_password: str) -> None:
    db.execute("UPDATE users SET pw_hash = ? WHERE username = ?", (hash_password(new_password), username))
    config.INITIAL_PASSWORD_FILE.unlink(missing_ok=True)
