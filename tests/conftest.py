import os
import tempfile

# Must be set before don_patcher.config is imported.
os.environ.setdefault("DON_PATCHER_DATA", tempfile.mkdtemp(prefix="don-patcher-test-"))
os.environ.setdefault("DON_PATCHER_ADMIN_PASSWORD", "test-password-123")
os.environ.setdefault("DON_PATCHER_COOKIE_SECURE", "false")
os.environ.setdefault("DON_PATCHER_SCAN_INTERVAL_HOURS", "0")
os.environ.setdefault("DON_PATCHER_SSH_TIMEOUT", "2")
