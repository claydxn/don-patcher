import time

import pytest
from fastapi.testclient import TestClient

from don_patcher.main import app

H = {"X-Don-Patcher": "1"}


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def login(client):
    r = client.post("/api/login", json={"username": "admin", "password": "test-password-123"}, headers=H)
    assert r.status_code == 200


def test_requires_login(client):
    assert client.get("/api/hosts").status_code == 401
    assert client.get("/").status_code == 200


def test_ui_files_are_revalidated(client):
    # Without this, browsers keep serving the previous app.js after an upgrade.
    for path in ("/", "/static/app.js", "/static/style.css"):
        assert client.get(path).headers["cache-control"] == "no-cache"


def test_bad_password(client):
    r = client.post("/api/login", json={"username": "admin", "password": "nope"}, headers=H)
    assert r.status_code == 401


def test_csrf_header_required(client):
    login(client)
    r = client.post("/api/hosts", json={"name": "x", "address": "127.0.0.1"})
    assert r.status_code == 403


def test_host_lifecycle_and_failed_scan(client):
    login(client)
    r = client.post("/api/hosts", json={"name": "unreachable", "address": "127.0.0.1", "port": 1}, headers=H)
    assert r.status_code == 200, r.text
    host_id = r.json()["id"]

    # The automatic first scan should fail quickly (nothing listens on port 1).
    for _ in range(50):
        jobs = client.get(f"/api/jobs?host_id={host_id}").json()
        if jobs and jobs[0]["status"] in ("success", "failed"):
            break
        time.sleep(0.1)
    assert jobs[0]["status"] == "failed"
    job = client.get(f"/api/jobs/{jobs[0]['id']}").json()
    assert "Cannot connect" in job["output"]

    host = client.get(f"/api/hosts/{host_id}").json()
    assert host["last_status"] == "error"

    # Patching an unscanned host is refused.
    r = client.post(f"/api/hosts/{host_id}/patch", json={"mode": "all"}, headers=H)
    assert r.status_code == 400

    r = client.put(f"/api/hosts/{host_id}", json={"name": "renamed", "address": "127.0.0.2", "port": 1}, headers=H)
    assert r.json()["name"] == "renamed"

    summary = client.get("/api/summary").json()
    assert summary["hosts"] == 1 and summary["errors"] == 1

    assert "ssh-ed25519" in client.get("/api/ssh-key").json()["public_key"]
    assert client.delete(f"/api/hosts/{host_id}", headers=H).status_code == 200


def test_invalid_host_rejected(client):
    login(client)
    r = client.post("/api/hosts", json={"name": "x", "address": "bad host; rm -rf /"}, headers=H)
    assert r.status_code == 422


def test_release_upgrade_requires_typed_confirmation(client):
    login(client)
    host_id = client.post("/api/hosts", json={"name": "confirm-me", "address": "127.0.0.1", "port": 1}, headers=H).json()["id"]
    r = client.post(f"/api/hosts/{host_id}/release-upgrade", json={"target": "13", "confirm": "wrong"}, headers=H)
    assert r.status_code == 400 and "Type the host name" in r.json()["detail"]
    r = client.post(f"/api/hosts/{host_id}/release-upgrade", json={"target": "13", "confirm": "confirm-me"}, headers=H)
    assert r.status_code in (400, 409)  # never scanned (or still scanning)
    for _ in range(50):
        if not client.get(f"/api/hosts/{host_id}").json()["busy"]:
            break
        time.sleep(0.1)
    client.delete(f"/api/hosts/{host_id}", headers=H)
