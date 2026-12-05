import sys

import pytest

FAKE = "sk-fake-TESTKEY-1234567890"


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("SV_SUITE_DATA", str(tmp_path))
    monkeypatch.delenv("STREX_LLM", raising=False)
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    for m in [m for m in sys.modules if m.startswith("suite.")]:
        del sys.modules[m]
    from fastapi.testclient import TestClient
    from suite.server.main import app
    return TestClient(app), tmp_path


def test_save_read_clear_and_never_leak(client):
    c, d = client
    assert c.get("/api/strex/status").json()["api_key_set"] is False
    r = c.put("/api/strex/settings", json={"model": "openai/gpt-5", "api_key": FAKE})
    assert r.status_code == 200 and FAKE not in r.text
    g = c.get("/api/strex/settings")
    assert g.json() == {"model": "openai/gpt-5", "api_key_saved": True} and FAKE not in g.text
    st = c.get("/api/strex/status")
    assert FAKE not in st.text and st.json()["api_key_set"] and st.json()["model"] == "openai/gpt-5"
    # editable without restart: change model only, key stays
    c.put("/api/strex/settings", json={"model": "openai/gpt-4o"})
    assert c.get("/api/strex/settings").json()["api_key_saved"] is True
    assert c.get("/api/strex/status").json()["model"] == "openai/gpt-4o"
    c.put("/api/strex/settings", json={"clear_key": True})
    assert c.get("/api/strex/settings").json()["api_key_saved"] is False
    assert (d / "strex_settings.json").exists()


def test_saved_settings_win_over_env(client, monkeypatch):
    c, _ = client
    monkeypatch.setenv("STREX_LLM", "env/model")
    assert c.get("/api/strex/status").json()["model"] == "env/model"
    c.put("/api/strex/settings", json={"model": "saved/model"})
    assert c.get("/api/strex/status").json()["model"] == "saved/model"


def test_rejects_bad_input_and_file_private(client):
    import os, stat
    c, d = client
    assert c.put("/api/strex/settings", json={"api_key": "a b"}).status_code == 400
    c.put("/api/strex/settings", json={"api_key": FAKE})
    mode = stat.S_IMODE(os.stat(d / "strex_settings.json").st_mode)
    assert mode == 0o600
