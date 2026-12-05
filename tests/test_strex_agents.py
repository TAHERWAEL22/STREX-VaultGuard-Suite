import json, sqlite3, sys
import pytest


def make_run(base, name="run-1"):
    d = base / "strex_work" / "strex_runs" / name
    (d / ".state").mkdir(parents=True)
    (d / "run.json").write_text(json.dumps({"status": "running", "start_time": "2026-12-05T10:00:00",
                                            "targets_info": [{"original": "http://localhost:3000"}]}))
    (d / ".state" / "agents.json").write_text(json.dumps(
        {"statuses": {"root": "running", "a2": "running"}, "names": {"root": "Coordinator", "a2": "Recon"}}))
    c = sqlite3.connect(d / ".state" / "agents.db")
    c.execute("create table agent_messages (id integer primary key, session_id text, message_data text, created_at text)")
    rows = [("root", {"role": "assistant", "content": "Plan: scan the login page"}),
            ("a2", {"type": "function_call", "name": "nmap", "arguments": "{\"host\":\"localhost\"}"}),
            ("a2", {"type": "function_call_output", "output": "80/tcp open"}),
            ("root", {"role": "user", "content": [{"text": "hello"}]})]
    for i, (a, m) in enumerate(rows, 1):
        c.execute("insert into agent_messages values (?,?,?,?)", (i, a, json.dumps(m), f"2026-12-05T10:00:{i:02d}"))
    c.commit(); c.close()


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("SV_SUITE_DATA", str(tmp_path))
    for m in [m for m in sys.modules if m.startswith("suite.")]:
        del sys.modules[m]
    from fastapi.testclient import TestClient
    from suite.server.main import app
    make_run(tmp_path)
    return TestClient(app)


def test_agents_and_messages(client):
    a = client.get("/api/strex/runs/run-1/agents").json()["agents"]
    assert {x["name"] for x in a} == {"Coordinator", "Recon"}
    m = client.get("/api/strex/runs/run-1/agents/a2/messages").json()
    assert [x["kind"] for x in m["messages"]] == ["tool", "output"] and m["last_id"] == 3
    assert client.get("/api/strex/runs/run-1/agents/a2/messages?after=3").json()["messages"] == []
    r = client.get("/api/strex/runs/run-1/agents/root/messages").json()["messages"]
    assert r[1]["text"] == "hello"


def test_safe_paths(client):
    assert client.get("/api/strex/runs/nope/agents").status_code == 404
    assert client.get("/api/strex/runs/..%2f..%2fx/agents").status_code in (400, 404)
