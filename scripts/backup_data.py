#!/usr/bin/env python3
"""Make a timestamped local backup of the suite's data/ folder.

data/ holds the only copy of your key pairs, uploaded files, the activity log
and the scan history, so it is worth copying somewhere else now and then.

Usage (from the project folder):
    py scripts/backup_data.py                      # -> %USERPROFILE%\\STREX-VaultGuard-backups
    py scripts/backup_data.py --dest D:\\backups    # choose the folder
    py scripts/backup_data.py --keep 10            # keep the 10 newest archives

The archive is a plain .zip named strex-vaultguard-data-YYYYMMDD-HHMMSS.zip,
written outside the project folder (inside is refused). It is written to a
temporary name first and renamed, so an interrupted run never leaves a
half-written backup that looks complete.

To restore: close the suite, delete (or rename) the current data/ folder,
unzip the archive next to app.py so that it recreates data/, then start the
suite again.
"""

from __future__ import annotations

import argparse
import os
import sys
import zipfile
from datetime import datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
ARCHIVE_PREFIX = "strex-vaultguard-data-"
DEFAULT_KEEP = 10


def _data_dir() -> Path:
    sys.path.insert(0, str(REPO_ROOT))
    from suite.paths import DATA_DIR  # imported here so SV_SUITE_DATA is honoured

    return Path(DATA_DIR).resolve()


def _is_inside(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def make_backup(dest: str | os.PathLike | None = None, keep: int = DEFAULT_KEEP) -> Path:
    data = _data_dir()
    if not data.is_dir():
        raise SystemExit(f"No data folder at {data}. Run the suite once first.")

    target_dir = Path(dest).expanduser().resolve() if dest else \
        Path.home() / "STREX-VaultGuard-backups"
    if _is_inside(target_dir, data) or _is_inside(target_dir, REPO_ROOT.resolve()):
        raise SystemExit(
            "Refusing to write the backup inside the project folder. "
            "Choose a folder outside it, for example --dest D:\\backups")
    target_dir.mkdir(parents=True, exist_ok=True)

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    out = target_dir / f"{ARCHIVE_PREFIX}{stamp}.zip"
    tmp = out.with_name(out.name + ".part")
    files = 0
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, dirs, names in os.walk(data):
            dirs[:] = sorted(d for d in dirs if d != "__pycache__")
            for fn in sorted(names):
                path = Path(root) / fn
                if path.is_symlink() or not path.is_file():
                    continue
                zf.write(path, Path("data") / path.relative_to(data))
                files += 1
    os.replace(tmp, out)

    if keep > 0:
        old = sorted(target_dir.glob(f"{ARCHIVE_PREFIX}*.zip"))[:-keep]
        for path in old:
            try:
                path.unlink()
            except OSError:
                pass

    print(f"Backed up {files} file(s) from {data}")
    print(f"Archive: {out}")
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Back up the suite's data/ folder.")
    parser.add_argument("--dest", help="folder to write the archive into (outside the project)")
    parser.add_argument("--keep", type=int, default=DEFAULT_KEEP,
                        help=f"how many archives to keep in that folder (default {DEFAULT_KEEP})")
    args = parser.parse_args(argv)
    make_backup(args.dest, args.keep)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
