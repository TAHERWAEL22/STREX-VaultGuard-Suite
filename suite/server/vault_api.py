"""VaultGuard API: encryption, signatures, classical ciphers, sensitive-data
scan, password strength, security score, anomaly detection and activity log."""

from __future__ import annotations

import os
import re
import shutil
import uuid
from pathlib import Path

from fastapi import APIRouter, File, Form, HTTPException, UploadFile
from pydantic import BaseModel

from ..paths import KEYS_DIR, OUTPUTS_DIR, UPLOADS_DIR, ensure_dirs
from ..vaultguard_core import classical, crypto_tools, sensitive
from ..vaultguard_core.logger import log_event, read_events
from ..vaultguard_core.password_check import check_password

router = APIRouter(prefix="/api/vault", tags=["vaultguard"])

# --------------------------------------------------------------------------
# Input hardening: every value below reaches the filesystem or a subprocess,
# so each one is checked before it is used.
# --------------------------------------------------------------------------

MAX_UPLOAD_BYTES = 50 * 1024 * 1024          # hard cap for one uploaded file
MAX_FILENAME_LEN = 100
KEY_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_CONTENT_TYPE_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,63}/[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,63}$"
)
_UNSAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._ -]")
_UPLOAD_CHUNK = 64 * 1024


class _UploadTooLarge(Exception):
    pass


def _check_content_type(content_type: str | None) -> None:
    """Reject a malformed declared type before anything is written.

    Any well-formed type/subtype is accepted: the toolkit exists to encrypt and
    scan arbitrary user files, and stored uploads keep a random prefix, are
    never executed and are never served back with their original type.
    """
    if not content_type:
        return                                   # no header: treated as octet-stream
    main_type = content_type.split(";", 1)[0].strip()
    if not _CONTENT_TYPE_RE.match(main_type):
        raise HTTPException(400, "Invalid file content type.")


def _clean_filename(name: str | None) -> str:
    """Reduce a client-supplied file name to a short, safe base name."""
    original = os.path.basename((name or "").replace("\\", "/"))
    safe = _UNSAFE_FILENAME_RE.sub("", original).strip(" .")
    if not safe:
        return "file"
    if len(safe) > MAX_FILENAME_LEN:
        stem, dot, ext = safe.rpartition(".")
        if dot and 0 < len(ext) <= 10:
            safe = stem[: MAX_FILENAME_LEN - len(ext) - 1] + "." + ext
        else:
            safe = safe[:MAX_FILENAME_LEN]
    return safe


def _save_upload(upload: UploadFile) -> str:
    """Store an uploaded file under uploads/ with a unique, safe name.

    The declared content type is checked, the name is cleaned, and the size is
    capped while streaming: an oversized upload is rejected (413) and the
    partial file is deleted, so nothing oversized ever stays on disk.
    """
    ensure_dirs()
    _check_content_type(upload.content_type)
    declared = getattr(upload, "size", None)
    if declared is not None and declared > MAX_UPLOAD_BYTES:
        raise HTTPException(
            413, f"File too large: the limit is {MAX_UPLOAD_BYTES // (1024 * 1024)} MB.")
    dest = UPLOADS_DIR / f"{uuid.uuid4().hex[:8]}_{_clean_filename(upload.filename)}"
    written = 0
    try:
        with open(dest, "wb") as f:
            while True:
                chunk = upload.file.read(_UPLOAD_CHUNK)
                if not chunk:
                    break
                written += len(chunk)
                if written > MAX_UPLOAD_BYTES:
                    raise _UploadTooLarge
                f.write(chunk)
    except _UploadTooLarge:
        dest.unlink(missing_ok=True)
        raise HTTPException(
            413, f"File too large: the limit is {MAX_UPLOAD_BYTES // (1024 * 1024)} MB.")
    return str(dest)


def _key_path(key_name: str, kind: str) -> str:
    """Path of <name>_<kind>.pem inside KEYS_DIR, or HTTP 400.

    key_name arrives straight from a form field, so it is allowlisted and the
    resolved path is then confirmed to sit directly inside KEYS_DIR: a value
    like "../../x" cannot walk out of the keys folder.
    """
    name = (key_name or "").strip()
    if not KEY_NAME_RE.match(name):
        raise HTTPException(
            400, "Invalid key name: use 1-64 letters, digits, '-' or '_'.")
    base = Path(KEYS_DIR).resolve()
    path = (base / f"{name}_{kind}.pem").resolve()
    if path.parent != base:
        raise HTTPException(400, "Invalid key name.")
    return str(path)


def _output_name(path: str) -> str:
    return os.path.basename(path)


@router.post("/encrypt")
def encrypt(file: UploadFile = File(...), password: str = Form(...)):
    src = _save_upload(file)
    try:
        out = crypto_tools.encrypt_file(src, password)
    except Exception as exc:
        log_event("encrypt", src, False)
        raise HTTPException(400, f"Encryption failed: {exc}")
    # move the artifact to outputs/ for download
    final = str(OUTPUTS_DIR / os.path.basename(out))
    shutil.move(out, final)
    log_event("encrypt", src, True)
    return {"ok": True, "download": f"/api/download/{_output_name(final)}"}


@router.post("/decrypt")
def decrypt(file: UploadFile = File(...), password: str = Form(...)):
    src = _save_upload(file)
    try:
        out = crypto_tools.decrypt_file(src, password)
    except Exception:
        log_event("decrypt", src, False)
        raise HTTPException(400, "Decryption failed: wrong password or corrupted file.")
    final = str(OUTPUTS_DIR / os.path.basename(out))
    shutil.move(out, final)
    log_event("decrypt", src, True)
    return {"ok": True, "download": f"/api/download/{_output_name(final)}"}


class KeysBody(BaseModel):
    name: str
    passphrase: str


@router.post("/keys")
def create_keys(body: KeysBody):
    name = (body.name or "").strip()
    if not KEY_NAME_RE.match(name):
        raise HTTPException(400, "Key name must be 1-64 letters, digits, '-' or '_'.")
    _key_path(name, "private")          # confirms the path stays inside KEYS_DIR
    existing = crypto_tools.list_keys()
    if name in existing:
        raise HTTPException(409, f"A key pair named '{name}' already exists.")
    crypto_tools.generate_keys(name, body.passphrase)
    log_event("generate_keys", name, True)
    return {"ok": True, "name": name}


@router.get("/keys")
def keys():
    return {"keys": crypto_tools.list_keys()}


@router.post("/sign")
def sign(file: UploadFile = File(...), key_name: str = Form(...), passphrase: str = Form(...)):
    priv = _key_path(key_name, "private")
    if not os.path.isfile(priv):
        raise HTTPException(404, f"No private key named '{key_name}'.")
    src = _save_upload(file)
    try:
        out = crypto_tools.sign_file(src, priv, passphrase)
    except Exception:
        log_event("sign", src, False)
        raise HTTPException(400, "Signing failed: wrong passphrase or unreadable key.")
    final = str(OUTPUTS_DIR / os.path.basename(out))
    shutil.move(out, final)
    log_event("sign", src, True)
    return {"ok": True, "download": f"/api/download/{_output_name(final)}"}


@router.post("/verify")
def verify(file: UploadFile = File(...), signature: UploadFile = File(...), key_name: str = Form(...)):
    pub = _key_path(key_name, "public")
    if not os.path.isfile(pub):
        raise HTTPException(404, f"No public key named '{key_name}'.")
    src = _save_upload(file)
    sig = _save_upload(signature)
    try:
        ok = crypto_tools.verify_file(src, sig, pub)
    except Exception as exc:
        log_event("verify", src, False)
        raise HTTPException(400, f"Verification failed: {exc}")
    log_event("verify", src, ok)
    return {"ok": ok}


class ClassicalBody(BaseModel):
    cipher: str          # caesar | vigenere
    action: str          # encrypt | decrypt | break
    text: str
    shift: int | None = None
    key: str | None = None


@router.post("/classical")
def classical_op(body: ClassicalBody):
    try:
        if body.cipher == "caesar":
            if body.action == "encrypt":
                return {"result": classical.caesar_encrypt(body.text, body.shift or 3)}
            if body.action == "decrypt":
                return {"result": classical.caesar_decrypt(body.text, body.shift or 3)}
            if body.action == "break":
                shift, plain = classical.caesar_break_frequency(body.text)
                return {"result": plain, "recovered_key": shift,
                        "all_shifts": classical.caesar_brute_force(body.text)}
        elif body.cipher == "vigenere":
            if body.action == "encrypt":
                return {"result": classical.vigenere(body.text, body.key or "")}
            if body.action == "decrypt":
                return {"result": classical.vigenere(body.text, body.key or "", decrypt=True)}
            if body.action == "break":
                res = classical.break_vigenere(body.text)
                res["kasiski"] = dict(res["kasiski"])
                res["ic_scores"] = [[length, round(ic, 4)] for length, ic in res["ic_scores"]]
                return {"result": res["plaintext"], "recovered_key": res["key"],
                        "key_length": res["key_length"], "ic_scores": res["ic_scores"],
                        "kasiski": res["kasiski"]}
        else:
            raise HTTPException(400, "Unknown cipher.")
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    raise HTTPException(400, "Unknown action.")


class TextBody(BaseModel):
    text: str


@router.post("/sensitive-text")
def sensitive_text(body: TextBody):
    findings, score, level = sensitive.scan_text(body.text)
    return {"findings": findings, "score": score, "level": level}


@router.post("/sensitive-file")
def sensitive_file(file: UploadFile = File(...)):
    src = _save_upload(file)
    findings, score, level = sensitive.scan_file(src)
    log_event("sensitive_scan", src, True)
    return {"findings": findings, "score": score, "level": level}


class PasswordBody(BaseModel):
    password: str


@router.post("/password")
def password(body: PasswordBody):
    score, warning, suggestions, crack_time = check_password(body.password)
    return {"score": score, "warning": warning, "suggestions": suggestions,
            "crack_time": crack_time}


@router.get("/score")
def score():
    from ..vaultguard_core.score import security_score, security_score_structured

    value, level, reasons = security_score()
    _, _, parts = security_score_structured()
    return {"score": value, "level": level, "reasons": reasons, "parts": parts}


@router.get("/anomalies")
def anomalies():
    try:
        from ..vaultguard_core.anomaly import detect

        feats = detect()
        bad = feats[feats["anomaly"] == -1].sort_values("score")
        rows = [
            {
                "window": idx.isoformat(),
                "total_ops": int(r["total_ops"]),
                "failures": int(r["failures"]),
                "decrypt_fails": int(r["decrypt_fails"]),
                "fail_ratio": round(float(r["fail_ratio"]), 2),
                "feedback": r["feedback"],
            }
            for idx, r in bad.iterrows()
        ]
        return {"anomalous_windows": rows, "windows_total": int(len(feats))}
    except FileNotFoundError:
        return {"anomalous_windows": [], "windows_total": 0, "note": "no_activity"}
    except Exception as exc:
        raise HTTPException(500, f"Anomaly detection failed: {exc}")


class FeedbackIn(BaseModel):
    window: str
    label: str  # false_alarm | attack | clear


@router.post("/anomalies/feedback")
def anomaly_feedback(body: FeedbackIn):
    """Mark an alert as a false alarm or a real attack; used the next time the model is refitted."""
    from ..vaultguard_core.anomaly import set_feedback

    try:
        set_feedback(body.window, body.label)
    except Exception as exc:
        raise HTTPException(400, f"Invalid feedback: {exc}")
    return {"ok": True}


@router.get("/log")
def activity_log(limit: int = 50):
    return {"events": read_events(limit)}


@router.post("/simulate-demo-data")
def simulate():
    """Generate demo activity so the AI Security Center has data to learn from."""
    from ..vaultguard_core.logger import LOG_FILE
    from ..vaultguard_core import simulate_logs

    if os.path.exists(LOG_FILE):
        os.remove(LOG_FILE)
    from ..vaultguard_core.anomaly import reset_model
    reset_model()
    simulate_logs.simulate_normal()
    simulate_logs.simulate_attack()
    return {"ok": True}
