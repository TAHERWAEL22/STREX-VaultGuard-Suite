"""Security score (adapted from VaultGuard score.py).

Adds security_score_structured() so the suite UI can render the breakdown in
both English and Arabic; security_score() keeps the original English output.
"""

import pandas as pd

from . import anomaly
from .logger import LOG_FILE


def security_score_structured():
    """Returns (score, level, parts) where parts are i18n-ready dicts."""
    try:
        df = pd.read_csv(LOG_FILE)
    except Exception:
        return 0, "No data", [{"k": "no_data"}]
    if df.empty:
        return 0, "No data", [{"k": "no_activity"}]

    df["success"] = df["success"].astype(str).str.lower() == "true"
    parts = []

    success_rate = df["success"].mean()
    pts_rate = round(success_rate * 40)
    parts.append({"k": "success_rate", "pct": f"{success_rate:.0%}", "pts": pts_rate, "max": 40})

    used_enc = bool((df["operation"] == "encrypt").any())
    parts.append({"k": "encryption", "used": used_enc})

    used_sign = bool((df["operation"] == "sign").any())
    parts.append({"k": "signing", "used": used_sign})

    alerts = 0
    try:
        feats = anomaly.detect()
        alerts = len(feats[(feats["anomaly"] == -1) & (feats["failures"] >= 5)])
    except Exception:
        pass
    penalty = min(alerts * 10, 30)
    parts.append({"k": "anomalies", "count": alerts, "penalty": penalty})

    score = pts_rate + (30 if used_enc else 0) + (20 if used_sign else 0) - penalty
    score = max(0, min(100, score))
    level = "Excellent" if score >= 80 else "Medium" if score >= 50 else "Weak"
    return score, level, parts


def security_score():
    """يرجّع (الدرجة، المستوى، قائمة الأسباب) — original English rendering."""
    score, level, parts = security_score_structured()
    reasons = []
    for p in parts:
        k = p["k"]
        if k == "no_data":
            reasons.append("No activity yet. Encrypt and sign a file first.")
        elif k == "no_activity":
            reasons.append("No activity yet.")
        elif k == "success_rate":
            reasons.append(f"Success rate {p['pct']}: {p['pts']}/{p['max']}")
        elif k == "encryption":
            reasons.append("Encryption used: 30/30" if p["used"] else "Encryption not used yet: 0/30")
        elif k == "signing":
            reasons.append("Signing used: 20/20" if p["used"] else "Signing not used yet: 0/20")
        elif k == "anomalies":
            reasons.append(f"Suspicious windows: {p['count']} (-{p['penalty']})")
    return score, level, reasons
