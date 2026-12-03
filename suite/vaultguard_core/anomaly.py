import pandas as pd
from sklearn.ensemble import IsolationForest

from .logger import LOG_FILE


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


def detect(contamination=0.03):
    feats = build_features()
    model = IsolationForest(n_estimators=200, contamination=contamination, random_state=42)
    X = feats.copy()
    feats["anomaly"] = model.fit_predict(X)
    feats["score"] = model.decision_function(X)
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