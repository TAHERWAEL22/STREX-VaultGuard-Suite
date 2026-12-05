import importlib, os, random, sys
from datetime import datetime, timedelta

import pytest


@pytest.fixture()
def mods(tmp_path, monkeypatch):
    monkeypatch.setenv("SV_SUITE_DATA", str(tmp_path))
    for m in [m for m in sys.modules if m.startswith("suite.")]:
        del sys.modules[m]
    from suite.vaultguard_core import anomaly, logger, simulate_logs
    return anomaly, logger, simulate_logs


def _demo(logger, sim):
    random.seed(5)
    sim.simulate_normal()
    sim.simulate_attack()


def test_saves_and_reuses_model(mods):
    anomaly, logger, sim = mods
    _demo(logger, sim)
    first = anomaly.detect()
    assert os.path.exists(anomaly.MODEL_FILE)
    mtime = os.path.getmtime(anomaly.MODEL_FILE)
    second = anomaly.detect()
    assert os.path.getmtime(anomaly.MODEL_FILE) == mtime  # not re-fitted
    assert list(first["anomaly"]) == list(second["anomaly"])
    bad = second[(second["anomaly"] == -1) & (second["failures"] >= 5)]
    # the 60-failure attack may straddle two 5-minute windows, depending on the clock
    assert len(bad) >= 1 and int(bad["failures"].max()) >= 30


def test_retrains_when_enough_new_data(mods):
    anomaly, logger, sim = mods
    _demo(logger, sim)
    anomaly.detect()
    old = anomaly.joblib.load(anomaly.MODEL_FILE)["meta"]["n_windows"]
    t = datetime.now() + timedelta(days=1)
    for i in range(30):
        logger.log_event("encrypt", "a.txt", True, (t + timedelta(minutes=10 * i)).isoformat(timespec="seconds"))
    anomaly.detect()
    assert anomaly.joblib.load(anomaly.MODEL_FILE)["meta"]["n_windows"] > old


def test_corrupt_model_falls_back(mods):
    anomaly, logger, sim = mods
    _demo(logger, sim)
    anomaly.detect()
    open(anomaly.MODEL_FILE, "wb").write(b"garbage")
    assert len(anomaly.detect()) > 0


def test_reset_and_log_reset(mods):
    anomaly, logger, sim = mods
    _demo(logger, sim)
    anomaly.detect()
    anomaly.reset_model()
    assert not os.path.exists(anomaly.MODEL_FILE)


def test_feedback_false_alarm_and_attack(mods):
    anomaly, logger, sim = mods
    _demo(logger, sim)
    feats = anomaly.detect()
    flagged = feats[feats["anomaly"] == -1]
    quiet = flagged[flagged["failures"] < 5].index[0]
    anomaly.set_feedback(quiet, "false_alarm")
    after = anomaly.detect()
    assert after.loc[quiet, "anomaly"] == 1
    attack = flagged["failures"].idxmax()
    anomaly.set_feedback(attack, "attack")
    after = anomaly.detect()
    assert after.loc[attack, "anomaly"] == -1
    assert after.loc[quiet, "anomaly"] == 1
    anomaly.set_feedback(quiet, "clear")
    assert str(quiet) not in anomaly.load_feedback()
    with pytest.raises(ValueError):
        anomaly.set_feedback(quiet, "bogus")


def test_api_endpoints(mods):
    anomaly, logger, sim = mods
    from fastapi.testclient import TestClient
    from suite.server.main import app
    c = TestClient(app)
    assert c.post("/api/vault/simulate-demo-data").json()["ok"]
    r = c.get("/api/vault/anomalies").json()
    assert r["windows_total"] > 0 and r["anomalous_windows"]
    w = r["anomalous_windows"][0]["window"]
    assert c.post("/api/vault/anomalies/feedback", json={"window": w, "label": "attack"}).status_code == 200
    r2 = c.get("/api/vault/anomalies").json()
    assert any(x["feedback"] == "attack" for x in r2["anomalous_windows"])
    assert c.post("/api/vault/anomalies/feedback", json={"window": w, "label": "x"}).status_code == 400
    assert c.get("/api/vault/score").status_code == 200
