"""Activity log for VaultGuard operations (adapted from VaultGuard logger.py)."""

import csv
import os
from datetime import datetime

from ..paths import LOGS_DIR, ensure_dirs

LOG_FILE = str(LOGS_DIR / "activity_log.csv")
FIELDS = ["timestamp", "operation", "file", "success"]


def log_event(operation, file, success, timestamp=None):
    ensure_dirs()
    is_new = not os.path.exists(LOG_FILE)
    with open(LOG_FILE, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        if is_new:
            w.writeheader()
        w.writerow({
            "timestamp": timestamp or datetime.now().isoformat(timespec="seconds"),
            "operation": operation,
            "file": os.path.basename(file),
            "success": success,
        })


def read_events(limit=None):
    """Newest-first list of log rows as dicts."""
    if not os.path.exists(LOG_FILE):
        return []
    with open(LOG_FILE, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    rows.reverse()
    return rows[:limit] if limit else rows
