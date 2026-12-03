"""Shared filesystem locations for the STREX x VaultGuard Suite.

Everything the suite writes lives under <repo>/data (or SV_SUITE_DATA),
so the project directory stays clean and .gitignore covers all artifacts.
"""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("SV_SUITE_DATA", BASE_DIR / "data"))

UPLOADS_DIR = DATA_DIR / "uploads"
OUTPUTS_DIR = DATA_DIR / "outputs"
KEYS_DIR = DATA_DIR / "keys"
LOGS_DIR = DATA_DIR / "logs"
STREX_WORK_DIR = DATA_DIR / "strex_work"


def ensure_dirs() -> None:
    for d in (DATA_DIR, UPLOADS_DIR, OUTPUTS_DIR, KEYS_DIR, LOGS_DIR, STREX_WORK_DIR):
        d.mkdir(parents=True, exist_ok=True)
