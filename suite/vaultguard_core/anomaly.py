import json
import os

import joblib
import pandas as pd
import sklearn
from sklearn.ensemble import IsolationForest

from ..paths import DATA_DIR
from .logger import LOG_FILE

MODEL_FILE = str(DATA_DIR / "models" / "isolation_forest.joblib")
FEATURE_COLS = ["total_ops", "failures", "decrypt_fails", "distinct_files", "fail_ratio"]
RETRAIN_MIN_NEW = 5      # retrain after at least this many new windows...
RETRAIN_FRACTION = 0.2   # ...and at least 20% growth of the history
FEEDBACK_FILE = str(DATA_DIR / "models" / "feedback.json")
LABELS = ("false_alarm", "attack")
FALSE_ALARM_WEIGHT = 5   # a window marked "false alarm" is shown to the model 5 times as normal


def build_features(path=LOG_FILE, window="5min"):
    df = pd.read_csv(path, parse_dates=["timestamp"])
    df["success"] = df["success"].astype(str).str.lower() == "true"
    df["fail"] = ~df["success"]
    df["decrypt_fail"] = (df["operation"] == "decrypt") & df["fail"]

    g = df.set_index("timestamp").sort_index().resample(window)
    feats = pd.DataFrame({
        "total_ops": g["operation"].count(),
        "failures": g["fail"].sum(),
        "decrypt_fails": g["decrypt_fail"].sum(),
        "distinct_files": g["file"].nunique(),
    })
    feats = feats[feats["total_ops"] > 0].copy()
    feats["fail_ratio"] = feats["failures"] / feats["total_ops"]
    return feats


def load_feedback():
    """{window_start_iso: "false_alarm" | "attack"} chosen by the user."""
    try:
        with open(FEEDBACK_FILE, encoding="utf-8") as f:
            data = json.load(f)
        return {k: v for k, v in data.items() if v in LABELS}
    except Exception:
        return {}


def set_feedback(window, label):
    """Store the user's verdict for one window. label=None/"clear" removes it."""
    key = str(pd.Timestamp(window))
    fb = load_feedback()
    if label in LABELS:
        fb[key] = label
    elif label in (None, "clear"):
        fb.pop(key, None)
    else:
        raise ValueError("label must be false_alarm, attack or clear")
    os.makedirs(os.path.dirname(FEEDBACK_FILE), exist_ok=True)
    tmp = FEEDBACK_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(fb, f, indent=1, sort_keys=True)
    os.replace(tmp, FEEDBACK_FILE)
    return fb


def _training_set(feats, fb):
    """Confirmed attacks are left out (so they stay unusual); false alarms count extra as normal."""
    X = feats[FEATURE_COLS]
    keys = feats.index.map(str)
    keep = X[[fb.get(k) != "attack" for k in keys]]
    if len(keep) < 2:
        keep = X
    extra = X[[fb.get(k) == "false_alarm" for k in keys]]
    if len(extra):
        keep = pd.concat([keep] + [extra] * (FALSE_ALARM_WEIGHT - 1))
    return keep


def _fit(X, contamination):
    model = IsolationForest(n_estimators=200, contamination=contamination, random_state=42)
    model.fit(X)
    return model


def _load_model(feats, contamination, fb):
    """Return a saved model that is still valid for this log, else None."""
    try:
        saved = joblib.load(MODEL_FILE)
        meta = saved["meta"]
        if (meta["sklearn"] != sklearn.__version__
                or meta["contamination"] != contamination
                or meta["cols"] != FEATURE_COLS
                or meta.get("feedback") != fb
                or meta["first_window"] != str(feats.index[0])):
            return None  # different library/settings, or the log was reset
        grown = len(feats) - meta["n_windows"]
        if grown < 0:
            return None
        if grown >= max(RETRAIN_MIN_NEW, RETRAIN_FRACTION * meta["n_windows"]):
            return None  # enough new data: retrain
        return saved["model"]
    except Exception:
        return None


def _save_model(model, feats, contamination, fb):
    try:
        os.makedirs(os.path.dirname(MODEL_FILE), exist_ok=True)
        tmp = MODEL_FILE + ".tmp"
        joblib.dump({"model": model, "meta": {
            "sklearn": sklearn.__version__, "contamination": contamination,
            "cols": FEATURE_COLS, "feedback": fb, "n_windows": len(feats),
            "first_window": str(feats.index[0])}}, tmp)
        os.replace(tmp, MODEL_FILE)  # atomic: never leaves a half-written model
    except Exception:
        pass  # saving is an optimisation; detection still works


def reset_model():
    """Forget the saved model and the feedback (used when the log is cleared)."""
    for f in (MODEL_FILE, FEEDBACK_FILE):
        try:
            os.remove(f)
        except OSError:
            pass


def detect(contamination=0.03):
    feats = build_features()
    X = feats[FEATURE_COLS].copy()
    fb = load_feedback()
    model = _load_model(feats, contamination, fb)
    if model is None:
        model = _fit(_training_set(feats, fb), contamination)
        _save_model(model, feats, contamination, fb)
    feats["anomaly"] = model.predict(X)
    feats["score"] = model.decision_function(X)
    feats["feedback"] = [fb.get(str(i), "") for i in feats.index]
    feats.loc[feats["feedback"] == "attack", "anomaly"] = -1       # user confirmed: stays flagged
    feats.loc[feats["feedback"] == "false_alarm", "anomaly"] = 1   # user said it is fine
    return feats


def report(min_failures=5):
    feats = detect()
    bad = feats[(feats["anomaly"] == -1) & (feats["failures"] >= min_failures)]
    bad = bad.sort_values("score")
    if bad.empty:
        print("No suspicious activity detected.")
        return
    print(f"{len(bad)} suspicious time window(s):\n")
    print(bad[["total_ops", "failures", "decrypt_fails", "fail_ratio", "score"]].round(2))


if __name__ == "__main__":
    report()