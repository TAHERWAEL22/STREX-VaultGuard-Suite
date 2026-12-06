"""STREX API: launch and monitor STREX penetration-test scans.

Scans run as local subprocesses of the `strex` CLI in non-interactive mode,
with the working directory set to the suite's data/strex_work folder so every
run lands in data/strex_work/strex_runs/<run_name>/ (run.json +
vulnerabilities.json + report files), which this API reads back.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
import signal
import subprocess
import time
import uuid
from pathlib import Path

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from ..paths import DATA_DIR, STREX_WORK_DIR, ensure_dirs

router = APIRouter(prefix="/api/strex", tags=["strex"])

RUNS_DIR_NAME = "strex_runs"

# --------------------------------------------------------------------------
# Input hardening for scan requests. The target and instruction are handed to
# the STREX CLI as argv elements, so they are validated here and then passed as
# single "--option=value" tokens: a value can never be parsed as another flag.
# --------------------------------------------------------------------------

_TARGET_MAX_LEN = 2048
_INSTRUCTION_MAX_LEN = 4000
_URL_TARGET_RE = re.compile(r"^(?:https?|postman)://[^\s]+$", re.IGNORECASE)
_HOST_TARGET_RE = re.compile(
    r"^(?:\[[0-9A-Fa-f:.]{2,45}\]|[A-Za-z0-9](?:[A-Za-z0-9._-]{0,252}[A-Za-z0-9])?)"
    r"(?::\d{1,5})?(?:/[^\s]*)?$"
)
_PATH_TARGET_RE = re.compile(r"^(?:\.{1,2}/|/|[A-Za-z]:[\\/]|[A-Za-z0-9._-]+/)[^\s]*$")
_RUN_NAME_BAD_RE = re.compile(r"[/\\\x00]")
_AGENT_ID_RE = re.compile(r"^[A-Za-z0-9_.:@-]{1,128}$")


def _validate_target(target: str) -> str:
    """Accept only a plausible URL, host/IP or local path, never a flag."""
    t = (target or "").strip()
    if not t:
        raise HTTPException(400, "Target is required.")
    if len(t) > _TARGET_MAX_LEN:
        raise HTTPException(400, "Target is too long.")
    if t.startswith("-"):
        raise HTTPException(400, "Invalid target.")
    if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in t):
        raise HTTPException(400, "Target must not contain spaces or control characters.")
    if not (_URL_TARGET_RE.match(t) or _HOST_TARGET_RE.match(t) or _PATH_TARGET_RE.match(t)):
        raise HTTPException(
            400, "Target must be an http/https URL, a domain or IP address, or a local path.")
    return t


def _validate_instruction(text: str) -> str:
    t = (text or "").strip()
    if len(t) > _INSTRUCTION_MAX_LEN:
        raise HTTPException(400, "Instruction is too long (max 4000 characters).")
    if any((ord(c) < 32 and c not in "\n\t") or ord(c) == 127 for c in t):
        raise HTTPException(400, "Instruction must not contain control characters.")
    return t

# scan_id -> {proc, started, target, mode, instruction, log_path}
_ACTIVE: dict[str, dict] = {}


def _strex_exe() -> str | None:
    return shutil.which("strex") or shutil.which("strex.exe")


SETTINGS_FILE = DATA_DIR / "strex_settings.json"  # inside data/, which is gitignored


def _read_settings() -> dict:
    d = _load_json(SETTINGS_FILE, {})
    return d if isinstance(d, dict) else {}


def _write_settings(d: dict) -> None:
    ensure_dirs()
    tmp = SETTINGS_FILE.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(d, f)
    os.replace(tmp, SETTINGS_FILE)
    try:
        os.chmod(SETTINGS_FILE, 0o600)
    except OSError:
        pass


def _effective_llm() -> tuple[str | None, str | None]:
    """Saved settings win over environment variables."""
    st = _read_settings()
    model = st.get("model") or os.environ.get("STREX_LLM")
    key = st.get("api_key") or os.environ.get("LLM_API_KEY") or os.environ.get("OPENAI_API_KEY")
    return model, key


def _runs_dir() -> Path:
    return STREX_WORK_DIR / RUNS_DIR_NAME


def _load_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


@router.get("/status")
def status():
    exe = _strex_exe()
    version = None
    if exe:
        try:
            out = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=20)
            version = (out.stdout or out.stderr).strip() or None
        except Exception:
            version = None
    docker = shutil.which("docker") is not None
    model, key = _effective_llm()
    api_key_set = bool(key)
    config_file = Path.home() / ".strex" / "cli-config.json"
    return {
        "installed": exe is not None,
        "path": exe,
        "version": version,
        "docker_available": docker,
        "model": model,
        "api_key_set": api_key_set,
        "config_file": str(config_file) if config_file.is_file() else None,
        "ready": bool(exe and docker and (model or config_file.is_file())),
    }


class SettingsIn(BaseModel):
    model: str | None = None
    api_key: str | None = None      # None = leave unchanged
    clear_key: bool = False


@router.get("/settings")
def get_settings():
    """Never returns the key itself, only whether one is saved."""
    st = _read_settings()
    return {"model": st.get("model") or "", "api_key_saved": bool(st.get("api_key"))}


@router.put("/settings")
def put_settings(body: SettingsIn):
    st = _read_settings()
    if body.model is not None:
        m = body.model.strip()
        if len(m) > 200 or any(c.isspace() for c in m):
            raise HTTPException(400, "Invalid model name.")
        if m:
            st["model"] = m
        else:
            st.pop("model", None)
    if body.clear_key:
        st.pop("api_key", None)
    elif body.api_key is not None and body.api_key.strip():
        k = body.api_key.strip()
        if len(k) > 500 or any(c.isspace() for c in k):
            raise HTTPException(400, "Invalid API key format.")
        st["api_key"] = k
    _write_settings(st)
    return {"ok": True, "model": st.get("model") or "", "api_key_saved": bool(st.get("api_key"))}


class ScanBody(BaseModel):
    target: str
    instruction: str | None = None
    scan_mode: str = "standard"   # quick | standard | deep


@router.post("/scan")
def start_scan(body: ScanBody):
    target = _validate_target(body.target)
    if body.scan_mode not in ("quick", "standard", "deep"):
        raise HTTPException(400, "Scan mode must be quick, standard or deep.")
    instruction = _validate_instruction(body.instruction or "")

    exe = _strex_exe()
    if not exe:
        raise HTTPException(400, "STREX is not installed on this machine. "
                                 "Install it first (see README, 'STREX setup').")

    ensure_dirs()
    scan_id = uuid.uuid4().hex[:10]
    log_path = STREX_WORK_DIR / f"suite_launch_{scan_id}.log"
    cmd = [exe, "-n", f"--scan-mode={body.scan_mode}", f"--target={target}"]
    display = list(cmd)
    if instruction:
        cmd.append(f"--instruction={instruction}")
        display.append("--instruction=***")

    log_file = open(log_path, "w", encoding="utf-8", errors="replace")
    log_file.write("$ " + " ".join(display) + "\n\n")
    log_file.flush()
    env = os.environ.copy()
    model, key = _effective_llm()
    if model:
        env["STREX_LLM"] = model
    if key:
        env["LLM_API_KEY"] = key
    try:
        proc = subprocess.Popen(
            cmd, cwd=str(STREX_WORK_DIR), env=env,
            stdout=log_file, stderr=subprocess.STDOUT,
            text=True,
        )
    except Exception as exc:
        log_file.close()
        raise HTTPException(500, f"Could not start STREX: {exc}")

    _ACTIVE[scan_id] = {
        "proc": proc, "log_file": log_file, "started": time.time(),
        "target": target, "mode": body.scan_mode,
        "instruction": bool(instruction), "log_path": str(log_path),
    }
    return {"ok": True, "scan_id": scan_id}


@router.post("/scan/{scan_id}/stop")
def stop_scan(scan_id: str):
    entry = _ACTIVE.get(scan_id)
    if not entry:
        raise HTTPException(404, "No active scan with this id.")
    proc: subprocess.Popen = entry["proc"]
    if proc.poll() is None:
        proc.terminate()
    return {"ok": True}


def _active_rows():
    rows = []
    done = []
    for scan_id, e in _ACTIVE.items():
        code = e["proc"].poll()
        rows.append({
            "scan_id": scan_id,
            "target": e["target"],
            "mode": e["mode"],
            "started": e["started"],
            "running": code is None,
            "exit_code": code,
            "log": _tail(e["log_path"], 4000),
        })
        if code is not None:
            done.append(scan_id)
    for scan_id in done:
        e = _ACTIVE.pop(scan_id)
        try:
            e["log_file"].close()
        except Exception:
            pass
    rows.sort(key=lambda r: r["started"], reverse=True)
    return rows


def _tail(path, n=4000):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            data = f.read()
        return data[-n:]
    except OSError:
        return ""


def _run_summaries():
    base = _runs_dir()
    if not base.is_dir():
        return []
    rows = []
    for child in base.iterdir():
        record = _load_json(child / "run.json", {})
        if not record:
            continue
        vulns = _load_json(child / "vulnerabilities.json", [])
        sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        if isinstance(vulns, list):
            for v in vulns:
                if isinstance(v, dict):
                    s = str(v.get("severity", "info")).lower()
                    sev[s] = sev.get(s, 0) + 1
        report_md = child / "penetration_test_report.md"
        rows.append({
            "run_name": child.name,
            "status": record.get("status", "unknown"),
            "started_at": record.get("start_time", ""),
            "ended_at": record.get("end_time", ""),
            "target": _target_of(record),
            "findings": len(vulns) if isinstance(vulns, list) else 0,
            "severity": sev,
            "has_report": report_md.is_file(),
            "mtime": (child / "run.json").stat().st_mtime,
        })
    rows.sort(key=lambda r: r["mtime"], reverse=True)
    return rows


def _target_of(record):
    targets = record.get("targets_info") or []
    originals = [t.get("original") for t in targets if isinstance(t, dict) and t.get("original")]
    if originals:
        return originals[0] if len(originals) == 1 else f"{originals[0]} +{len(originals)-1}"
    instr = str(record.get("user_instruction") or record.get("instruction") or "").strip()
    return instr.splitlines()[0] if instr else ""


@router.get("/scans")
def scans():
    return {"active": _active_rows(), "runs": _run_summaries()}


def _run_dir_checked(run_name: str) -> Path:
    """Resolve a run folder and confirm it sits directly inside strex_runs/."""
    name = run_name or ""
    if not name or len(name) > 160 or _RUN_NAME_BAD_RE.search(name) or ".." in name:
        raise HTTPException(400, "Bad run name.")
    base = _runs_dir().resolve()
    run_dir = (base / name).resolve()
    if run_dir.parent != base or not run_dir.is_dir():
        raise HTTPException(404, "Run not found.")
    return run_dir


def _item_text(item: dict) -> tuple[str, str]:
    """(kind, text) for one stored agent message, kept short for the UI."""
    typ = item.get("type")
    if typ == "function_call":
        return "tool", f"{item.get('name', '?')}({str(item.get('arguments', ''))[:600]})"
    if typ == "function_call_output":
        return "output", str(item.get("output", ""))[:1200]
    content = item.get("content")
    if isinstance(content, list):
        content = " ".join(str(c.get("text", "")) for c in content if isinstance(c, dict))
    role = item.get("role") or typ or "event"
    return str(role), str(content or "")[:1500]


@router.get("/runs/{run_name}/agents")
def run_agents(run_name: str):
    """Agents of a run (name + status), read from STREX's own state files."""
    run_dir = _run_dir_checked(run_name)
    data = _load_json(run_dir / ".state" / "agents.json", {})
    statuses = data.get("statuses") or {}
    names = data.get("names") or {}
    if not isinstance(statuses, dict) or not isinstance(names, dict):
        return {"agents": []}
    return {"agents": [{"id": str(a), "name": str(names.get(a, a)), "status": str(st)}
                       for a, st in statuses.items()]}


@router.get("/runs/{run_name}/agents/{agent_id}/messages")
def run_agent_messages(run_name: str, agent_id: str, after: int = 0):
    """One agent's live output (its messages and tool calls), read-only."""
    if not _AGENT_ID_RE.match(agent_id or ""):
        raise HTTPException(400, "Bad agent id.")
    run_dir = _run_dir_checked(run_name)
    db = run_dir / ".state" / "agents.db"
    if not db.is_file():
        return {"messages": [], "last_id": after}
    conn = None
    try:
        conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True, check_same_thread=False, timeout=2)
        rows = conn.execute(
            "select id, message_data, created_at from agent_messages "
            "where session_id = ? and id > ? order by id limit 500", (agent_id, after)).fetchall()
    except sqlite3.Error:
        return {"messages": [], "last_id": after}
    finally:
        if conn is not None:
            conn.close()
    out = []
    for rid, data, ts in rows:
        try:
            item = json.loads(data)
        except (TypeError, ValueError):
            continue
        if isinstance(item, dict):
            kind, text = _item_text(item)
            out.append({"id": rid, "ts": str(ts), "kind": kind, "text": text})
    return {"messages": out, "last_id": rows[-1][0] if rows else after}


@router.get("/runs/{run_name}")
def run_detail(run_name: str):
    if "/" in run_name or ".." in run_name:
        raise HTTPException(400, "Bad run name.")
    run_dir = _runs_dir() / run_name
    if not run_dir.is_dir():
        raise HTTPException(404, "Run not found.")
    record = _load_json(run_dir / "run.json", {})
    vulns = _load_json(run_dir / "vulnerabilities.json", [])
    report_md = run_dir / "penetration_test_report.md"
    report = report_md.read_text(encoding="utf-8", errors="replace") if report_md.is_file() else None
    return {
        "run_name": run_name,
        "record": record,
        "vulnerabilities": vulns if isinstance(vulns, list) else [],
        "report_markdown": report,
    }
