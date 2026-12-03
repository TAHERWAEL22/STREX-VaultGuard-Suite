"""Dashboard aggregation: security score, counters and the merged activity feed."""

from __future__ import annotations

import csv
import json
import os
from collections import Counter

from fastapi import APIRouter

from ..paths import STREX_WORK_DIR
from ..vaultguard_core.logger import LOG_FILE, read_events

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


def _load_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return default


def _strex_runs():
    base = STREX_WORK_DIR / "strex_runs"
    if not base.is_dir():
        return []
    rows = []
    for child in base.iterdir():
        record = _load_json(child / "run.json", {})
        if not record:
            continue
        vulns = _load_json(child / "vulnerabilities.json", [])
        rows.append({"run_name": child.name, "record": record,
                     "vulns": vulns if isinstance(vulns, list) else [],
                     "mtime": os.path.getmtime(child / "run.json")})
    rows.sort(key=lambda r: r["mtime"], reverse=True)
    return rows


@router.get("")
def dashboard():
    # VaultGuard counters
    op_counts: Counter = Counter()
    fail_count = 0
    if os.path.exists(LOG_FILE):
        with open(LOG_FILE, newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                op_counts[row.get("operation", "?")] += 1
                if str(row.get("success", "")).lower() != "true":
                    fail_count += 1

    try:
        from ..vaultguard_core.score import security_score_structured
        score, level, parts = security_score_structured()
    except Exception:
        score, level, parts = 0, "No data", []

    # STREX counters
    runs = _strex_runs()
    sev = Counter()
    total_findings = 0
    for r in runs:
        for v in r["vulns"]:
            if isinstance(v, dict):
                sev[str(v.get("severity", "info")).lower()] += 1
                total_findings += 1

    # Merged activity feed
    feed = []
    for e in read_events(15):
        feed.append({
            "kind": "vault",
            "time": e.get("timestamp", ""),
            "op": e.get("operation", ""),
            "file": e.get("file", ""),
            "ok": str(e.get("success", "")).lower() == "true",
        })
    for r in runs[:10]:
        rec = r["record"]
        targets = rec.get("targets_info") or []
        target = next((t.get("original") for t in targets
                       if isinstance(t, dict) and t.get("original")), r["run_name"])
        feed.append({
            "kind": "strex",
            "time": str(rec.get("start_time", "")),
            "run": r["run_name"],
            "target": target,
            "ok": rec.get("status") == "completed",
        })
    feed.sort(key=lambda x: x["time"], reverse=True)

    return {
        "score": score,
        "level": level,
        "parts": parts,
        "vault": {
            "operations": dict(op_counts),
            "failed_operations": fail_count,
            "total_operations": sum(op_counts.values()),
        },
        "strex": {
            "runs": len(runs),
            "findings": total_findings,
            "severity": {k: sev.get(k, 0) for k in ("critical", "high", "medium", "low", "info")},
        },
        "activity": feed[:20],
    }
