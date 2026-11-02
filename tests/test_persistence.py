"""An upgrade restarts the app against the existing data directory; nothing may be lost."""

from fastapi.testclient import TestClient

from don_patcher import config
from don_patcher.main import app

H = {"X-Don-Patcher": "1"}
INITIAL = "test-password-123"
CHANGED = "my-new-admin-password"


def login(client, password):
    return client.post("/api/login", json={"username": "admin", "password": password}, headers=H)


def test_password_hosts_and_keys_survive_restart():
    with TestClient(app) as client:
        assert login(client, INITIAL).status_code == 200
        assert client.post("/api/password", json={"current_password": INITIAL, "new_password": CHANGED},
                           headers=H).status_code == 200
        host = client.post("/api/hosts", json={"name": "keep-me", "address": "127.0.0.1", "port": 1},
                           headers=H).json()
        public_key = client.get("/api/ssh-key").json()["public_key"]
        secret = config.SECRET_FILE.read_text()

    # Second startup = what happens after `git pull && bash deploy/install.sh`.
    with TestClient(app) as client:
        assert login(client, INITIAL).status_code == 401
        assert login(client, CHANGED).status_code == 200
        assert any(h["id"] == host["id"] and h["name"] == "keep-me" for h in client.get("/api/hosts").json())
        assert client.get("/api/ssh-key").json()["public_key"] == public_key
        assert config.SECRET_FILE.read_text() == secret

        # Restore state for other tests.
        client.delete(f"/api/hosts/{host['id']}", headers=H)
        client.post("/api/password", json={"current_password": CHANGED, "new_password": INITIAL}, headers=H)
