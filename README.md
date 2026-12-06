# STREX × VaultGuard — Unified Security Suite

One product that brings two tools together under a single, bilingual
(Arabic / English) dashboard:

- **STREX** — autonomous AI penetration-testing agents. Give it a target
  (URL, domain, IP, repository or API spec) and it probes the target inside a
  Docker sandbox, then reports real vulnerabilities.
  Source: [TAHERWAEL22/STREX](https://github.com/TAHERWAEL22/STREX)
- **VaultGuard** — a file-security toolkit: AES-256-GCM encryption, RSA-PSS
  digital signatures, ML anomaly detection over the activity log, a sensitive
  data scanner, password strength analysis and classical ciphers with
  automatic breaking.
  Source: [amirelnagaar148-source/VaultGuard](https://github.com/amirelnagaar148-source/VaultGuard)

Both original repositories are unchanged; this repo is the combined product.

## What you get

- **Dashboard** — security score, operation counters, findings by severity,
  and one merged activity feed for both tools.
- **Encrypt / Decrypt** — AES-256-GCM with PBKDF2 (600k iterations).
- **Sign / Verify** — RSA-2048 PSS key pairs, file signing and verification.
- **Classical Ciphers** — Caesar and Vigenère, plus automatic breaking
  (frequency analysis, index of coincidence, Kasiski).
- **Password Lab** — zxcvbn strength score, crack-time estimate and advice.
- **Sensitive Data Scan** — emails, credit cards (Luhn), Egyptian national
  IDs, phone numbers and leaked secrets in text or files.
- **AI Security Center** — Isolation Forest flags suspicious time windows in
  the activity log (e.g. repeated failed decryptions).
- **STREX Scans** — launch and monitor STREX scans, watch live console
  output, browse scan history, findings and full reports.

Accessibility: full Arabic RTL + English UI, keyboard navigation
(Alt+1…9 jumps between sections), ARIA labels and live regions, high-contrast
mode, large-text mode, and `prefers-reduced-motion` support.

## Run it (Windows 11)

Requirements: Python 3.12+ (`py` launcher). Docker Desktop and a configured
LLM are only needed for the STREX scanning part; everything VaultGuard does
works without them.

```bat
git clone <this-repo-url>
cd STREX-VaultGuard-Suite
py -m pip install -r requirements.lock
py app.py
```

`requirements.txt` lists the minimum versions; `requirements.lock` pins the
exact versions that were tested together (runtime dependencies only). Use the
lock file for a reproducible install, or `-r requirements.txt` if you would
rather resolve the latest compatible releases yourself.

or simply double-click **`run.bat`**.

Then open **http://127.0.0.1:8787** in your browser. Everything runs locally;
your files and keys stay under `data/` on your own machine.

## STREX setup (for the scanning part)

1. Install Docker Desktop and start it.
2. Install STREX (from its own repo):
   ```bat
   py -m pip install strex
   ```
   or follow the install instructions in the STREX repository.
3. Configure the model:
   ```bat
   setx STREX_LLM "openai/gpt-5"
   setx LLM_API_KEY "sk-..."
   ```
   (close and reopen the terminal afterwards), or run `strex auth login`.
4. Open the **STREX Scans** page in the suite — the status card turns green
   when everything is ready.

## Project layout

```
app.py                 launcher
run.bat                Windows one-click run
requirements.txt
suite/
  paths.py             data locations
  vaultguard_core/     VaultGuard engines (adapted copies; original repo untouched)
  server/              FastAPI backend (dashboard, vault, strex APIs)
  web/                 dashboard frontend (HTML/CSS/JS, EN + AR)
data/                  created at runtime: uploads, outputs, keys, logs, strex runs
```

## Backups

`data/` holds the only copy of your key pairs, uploads, activity log and scan
history. Back it up outside the project folder:

```bat
py scripts\backup_data.py                       :: -> %USERPROFILE%\STREX-VaultGuard-backups
py scripts\backup_data.py --dest D:\backups     :: choose the folder
py scripts\backup_data.py --keep 10             :: keep the 10 newest archives
```

or double-click **`backup_data.bat`**. Each run writes one timestamped
`strex-vaultguard-data-YYYYMMDD-HHMMSS.zip` (a plain zip of `data/`), written
to a temporary name first and renamed, so an interrupted run never leaves a
half-written backup. The script refuses to write inside the project folder.

To restore: close the suite, rename the current `data/` folder, unzip the
archive next to `app.py` so it recreates `data/`, then start the suite again.

## Notes

- Educational project. The crypto has not been independently audited; do not
  rely on it to protect highly sensitive data.
- Only scan targets you own or have written permission to test.
- **Local-only by design.** The suite has no login and no rate limiting because
  it listens on `127.0.0.1` for one local user. Do not expose it to a network
  (no port forwarding, no reverse proxy, no `0.0.0.0`) as it stands.
- Uploads are capped at 50 MB per file; key names, download names, run names
  and scan targets are validated before they reach the filesystem or a
  subprocess; and the server rejects requests that carry a foreign `Origin`.

## Credits and licenses

- **STREX** is built on [UseStrix/strix](https://github.com/UseStrix/strix), released under the Apache License 2.0. The STREX repository keeps the original license text and copyright notices, and lists what was changed from upstream (rebrand, telemetry and managed-cloud client removed). The upstream project ships no separate NOTICE file.
- **VaultGuard** is by Amir Elnagaar ([amirelnagaar148-source/VaultGuard](https://github.com/amirelnagaar148-source/VaultGuard)). The engines in `suite/vaultguard_core/` are adapted copies of his code. They only redirect file locations into this suite's data folder. All credit for VaultGuard goes to him.
- The dashboard, the STREX scan control panel, the VaultGuard integration and the security hardening in this repository were written by Taher Wael.
