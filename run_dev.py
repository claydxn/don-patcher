"""Run don-patcher locally over plain HTTP for development: python run_dev.py"""

import os
from pathlib import Path

os.environ.setdefault("DON_PATCHER_DATA", str(Path(__file__).parent / "data"))
os.environ.setdefault("DON_PATCHER_COOKIE_SECURE", "false")
os.environ.setdefault("DON_PATCHER_ADMIN_PASSWORD", "admin-dev-password")

import uvicorn  # noqa: E402

if __name__ == "__main__":
    uvicorn.run("don_patcher.main:app", host="127.0.0.1", port=int(os.environ.get("PORT", "8080")), reload=False)
