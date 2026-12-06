"""Security hardening checks: path traversal, upload limits, argv injection,
same-origin guard, download paths and the data backup script."""

import importlib.util
import sys
import zipfile
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture()
def app_env(tmp_path, monkeypatch):
    monkeypatch.setenv("SV_SUITE_DATA", str(tmp_path / "data"))
    for m in [m for m in sys.modules if m == "suite" or m.startswith("suite.")]:
        del sys.modules[m]
    from fastapi.testclient import TestClient

    import suite.paths as paths
    from suite.server import main, strex_api, vault_api

    client = TestClient(main.app)
    return {"client": client, "paths": paths, "vault": vault_api, "strex": strex_api}


# ---------------------------------------------------------------- 1. paths --
def test_sign_rejects_traversal_in_key_name(app_env):
    c = app_env["client"]
    for bad in ["../../etc/passwd", "../secret", "a/b", "..", "a b", "x" * 65]:
        r = c.post("/api/vault/sign",
                   files={"file": ("a.txt", b"hello", "text/plain")},
                   data={"key_name": bad, "passphrase": "pw"})
        assert r.status_code == 400, (bad, r.status_code, r.text)
        assert "Invalid key name" in r.json()["detail"]
    # an empty value is rejected by request validation before it reaches the code
    r = c.post("/api/vault/sign", files={"file": ("a.txt", b"hello", "text/plain")},
               data={"key_name": "", "passphrase": "pw"})
    assert r.status_code in (400, 422)


def test_verify_rejects_traversal_in_key_name(app_env):
    c = app_env["client"]
    r = c.post("/api/vault/verify",
               files={"file": ("a.txt", b"hello", "text/plain"),
                      "signature": ("a.sig", b"sig", "application/octet-stream")},
               data={"key_name": "../../keys/evil"})
    assert r.status_code == 400


def test_key_path_stays_inside_keys_dir(app_env):
    vault = app_env["vault"]
    keys_dir = app_env["paths"].KEYS_DIR.resolve()
    ok = Path(vault._key_path("my-key_1", "private"))
    assert ok.parent == keys_dir and ok.name == "my-key_1_private.pem"
    for bad in ["../x", "/etc/passwd", "a/b", "..", "x" * 65]:
        with pytest.raises(Exception) as exc:
            vault._key_path(bad, "private")
        assert getattr(exc.value, "status_code", None) == 400


def test_create_key_validates_name_and_signing_still_works(app_env):
    c = app_env["client"]
    assert c.post("/api/vault/keys", json={"name": "bad name!", "passphrase": "pw"}).status_code == 400
    assert c.post("/api/vault/keys", json={"name": "good_key-1", "passphrase": "pw"}).status_code == 200
    r = c.post("/api/vault/sign",
               files={"file": ("a.txt", b"hello", "text/plain")},
               data={"key_name": "good_key-1", "passphrase": "pw"})
    assert r.status_code == 200 and r.json()["ok"]


def test_download_rejects_traversal(app_env):
    c = app_env["client"]
    for bad in ["..%2f..%2fetc%2fpasswd", "..", "%2e%2e%2fsecret"]:
        r = c.get(f"/api/download/{bad}")
        assert r.status_code in (400, 404), (bad, r.status_code)
    assert c.get("/api/download/nothing.enc").status_code == 404


# ---------------------------------------------------------------- 2. uploads --
def test_upload_size_cap_rejects_before_keeping_anything(app_env, monkeypatch):
    c, vault = app_env["client"], app_env["vault"]
    monkeypatch.setattr(vault, "MAX_UPLOAD_BYTES", 1024)
    big = b"x" * 5000
    r = c.post("/api/vault/encrypt", files={"file": ("big.txt", big, "text/plain")},
               data={"password": "pw"})
    assert r.status_code == 413
    uploads = app_env["paths"].UPLOADS_DIR
    assert not uploads.is_dir() or not any(uploads.iterdir())


def test_upload_content_type_must_be_well_formed(app_env):
    c = app_env["client"]
    r = c.post("/api/vault/encrypt", files={"file": ("a.txt", b"hi", "not-a-mime")},
               data={"password": "pw"})
    assert r.status_code == 400 and "content type" in r.json()["detail"]


def test_upload_filename_cannot_escape_uploads_dir(app_env):
    c = app_env["client"]
    r = c.post("/api/vault/encrypt",
               files={"file": ("../../evil.txt", b"hi", "text/plain")},
               data={"password": "pw"})
    assert r.status_code == 200
    uploads = app_env["paths"].UPLOADS_DIR.resolve()
    stored = list(uploads.iterdir())
    assert stored and all(p.resolve().parent == uploads for p in stored)
    assert all("evil" in p.name and "/" not in p.name for p in stored)


# ------------------------------------------------------------ 3. strex argv --
def test_scan_target_validation(app_env):
    strex = app_env["strex"]
    for good in ["https://example.com", "example.com", "192.168.1.42",
                 "localhost:3000", "host.docker.internal:3000", "./my-project"]:
        assert strex._validate_target(good) == good
    for bad in ["--foo", "--target=x", "-t x", "http://a b", "javascript:alert(1)",
                "x" * 3000, "", "a\x00b"]:
        with pytest.raises(Exception) as exc:
            strex._validate_target(bad)
        assert getattr(exc.value, "status_code", None) == 400


def test_scan_endpoint_rejects_flag_like_target_first(app_env):
    c = app_env["client"]
    r = c.post("/api/strex/scan", json={"target": "--scan-mode=deep", "scan_mode": "quick"})
    assert r.status_code == 400 and "Invalid target" in r.json()["detail"]
    # a valid target on a machine without STREX fails for the honest reason
    r = c.post("/api/strex/scan", json={"target": "https://example.com", "scan_mode": "quick"})
    assert r.status_code == 400 and "not installed" in r.json()["detail"]


def test_scan_command_never_puts_target_in_a_flag_position(app_env, monkeypatch):
    """The target is passed as one --target=<value> token, so a leading '-' can
    never become a separate argv element (checked with a stub executable)."""
    strex = app_env["strex"]
    seen = {}

    class _Proc:
        pass

    def fake_popen(cmd, **kwargs):
        seen["cmd"] = cmd
        return _Proc()

    monkeypatch.setattr(strex, "_strex_exe", lambda: "strex")
    monkeypatch.setattr(strex.subprocess, "Popen", fake_popen)
    strex.ensure_dirs()
    body = strex.ScanBody(target="example.com", instruction="focus on auth", scan_mode="quick")
    assert strex.start_scan(body)["ok"]
    cmd = seen["cmd"]
    assert cmd[0] == "strex" and cmd[1] == "-n"
    assert "--target=example.com" in cmd
    assert not any(a.startswith("-") and "example.com" in a and not a.startswith("--target=")
                   for a in cmd)
    assert "--instruction=focus on auth" in cmd
    for part in cmd[1:]:
        assert part in ("-n", "--scan-mode=quick", "--target=example.com",
                        "--instruction=focus on auth")


def test_run_and_agent_names_are_checked(app_env):
    c = app_env["client"]
    assert c.get("/api/strex/runs/..%2f..%2fetc/agents").status_code in (400, 404)
    assert c.get("/api/strex/runs/nope/agents").status_code == 404


# --------------------------------------------------------------- 5. origin --
def test_foreign_origin_is_rejected(app_env):
    c = app_env["client"]
    assert c.get("/api/health").status_code == 200
    assert c.get("/api/health", headers={"Origin": "http://127.0.0.1"}).status_code == 200
    assert c.get("/api/health", headers={"Origin": "http://localhost"}).status_code == 200
    for bad in ["http://evil.example", "https://127.0.0.1.evil.example", "null",
                "http://127.0.0.1:9999", "file://"]:
        r = c.get("/api/health", headers={"Origin": bad})
        assert r.status_code == 403, (bad, r.status_code)


def test_foreign_origin_cannot_post_a_form(app_env):
    c = app_env["client"]
    r = c.post("/api/vault/encrypt", files={"file": ("a.txt", b"hi", "text/plain")},
               data={"password": "pw"}, headers={"Origin": "http://attacker.example"})
    assert r.status_code == 403


def test_server_binds_loopback_only():
    src = (REPO_ROOT / "suite" / "server" / "main.py").read_text(encoding="utf-8")
    assert 'BIND_HOST = "127.0.0.1"' in src
    assert "host=BIND_HOST" in src
    assert "0.0.0.0" not in src.replace("never 0.0.0.0", "")


# --------------------------------------------------------------- 4. backup --
def _backup_module():
    spec = importlib.util.spec_from_file_location(
        "backup_data", REPO_ROOT / "scripts" / "backup_data.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_backup_writes_archive_outside_the_repo(tmp_path, monkeypatch):
    data = tmp_path / "data"
    (data / "keys").mkdir(parents=True)
    (data / "keys" / "k_private.pem").write_text("secret", encoding="utf-8")
    (data / "logs").mkdir()
    (data / "logs" / "activity_log.csv").write_text("a,b\n", encoding="utf-8")
    monkeypatch.setenv("SV_SUITE_DATA", str(data))
    for m in [m for m in sys.modules if m == "suite" or m.startswith("suite.")]:
        del sys.modules[m]
    mod = _backup_module()
    dest = tmp_path / "backups"
    out = mod.make_backup(dest=dest, keep=2)
    assert out.is_file() and out.parent == dest
    with zipfile.ZipFile(out) as zf:
        names = set(zf.namelist())
    assert "data/keys/k_private.pem" in names and "data/logs/activity_log.csv" in names
    assert not list(dest.glob("*.part"))


def test_backup_refuses_to_write_inside_the_project(tmp_path, monkeypatch):
    data = tmp_path / "data"
    data.mkdir()
    (data / "f.txt").write_text("x", encoding="utf-8")
    monkeypatch.setenv("SV_SUITE_DATA", str(data))
    for m in [m for m in sys.modules if m == "suite" or m.startswith("suite.")]:
        del sys.modules[m]
    mod = _backup_module()
    with pytest.raises(SystemExit):
        mod.make_backup(dest=REPO_ROOT / "backups-inside", keep=1)
    with pytest.raises(SystemExit):
        mod.make_backup(dest=data / "nested", keep=1)
    assert not (REPO_ROOT / "backups-inside").exists()
