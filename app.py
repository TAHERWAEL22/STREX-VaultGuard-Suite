#!/usr/bin/env python3
"""Launcher for the STREX x VaultGuard Suite.

Run:  py app.py        (Windows)
      python3 app.py   (Linux / macOS)

Then open http://127.0.0.1:8787 in your browser.
"""

from suite.server.main import main

if __name__ == "__main__":
    main()
