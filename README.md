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
py -m pip install -r requirements.txt
py app.py
```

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

## Notes

- Educational project. The crypto has not been independently audited; do not
  rely on it to protect highly sensitive data.
- Only scan targets you own or have written permission to test.
