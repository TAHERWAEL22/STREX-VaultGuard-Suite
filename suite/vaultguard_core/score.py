import pandas as pd

from . import anomaly
from .logger import LOG_FILE


def security_score():
    """يرجّع (الدرجة، المستوى، قائمة الأسباب)."""
    try:
        df = pd.read_csv(LOG_FILE)
    except Exception:
        return 0, "No data", ["No activity yet. Encrypt and sign a file first."]
    if df.empty:
        return 0, "No data", ["No activity yet."]

    df["success"] = df["success"].astype(str).str.lower() == "true"
    reasons = []

    success_rate = df["success"].mean()
    pts_rate = round(success_rate * 40)
    reasons.append(f"Success rate {success_rate:.0%}: {pts_rate}/40")

    used_enc = (df["operation"] == "encrypt").any()
    reasons.append("Encryption used: 30/30" if used_enc else "Encryption not used yet: 0/30")

    used_sign = (df["operation"] == "sign").any()
    reasons.append("Signing used: 20/20" if used_sign else "Signing not used yet: 0/20")

    alerts = 0
    try:
        feats = anomaly.detect()
        alerts = len(feats[(feats["anomaly"] == -1) & (feats["failures"] >= 5)])
    except Exception:
        pass
    penalty = min(alerts * 10, 30)
    reasons.append(f"Suspicious windows: {alerts} (-{penalty})")

    score = pts_rate + (30 if used_enc else 0) + (20 if used_sign else 0) - penalty
    score = max(0, min(100, score))
    level = "Excellent" if score >= 80 else "Medium" if score >= 50 else "Weak"
    return score, level, reasons