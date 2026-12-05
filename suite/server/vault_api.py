"""VaultGuard API: encryption, signatures, classical ciphers, sensitive-data
scan, password strength, security score, anomaly detection and activity log."""

from __future__ import annotations

import os
import shutil
import uuid

from fastapi import APIRouter, File, Form, HTTPException, UploadFile
from pydantic import BaseModel

from ..paths import KEYS_DIR, OUTPUTS_DIR, UPLOADS_DIR, ensure_dirs
from ..vaultguard_core import classical, crypto_tools, sensitive
from ..vaultguard_core.logger import log_event, read_events
from ..vaultguard_core.password_check import check_password

router = APIRouter(prefix="/api/vault", tags=["vaultguard"])


def _save_upload(upload: UploadFile) -> str:
    """Store an uploaded file under uploads/ with a unique, safe name."""
    ensure_dirs()
    original = os.path.basename(upload.filename or "file")
    safe = "".join(c for c in original if c.isalnum() or c in "._- ").strip() or "file"
    dest = str(UPLOADS_DIR / f"{uuid.uuid4().hex[:8]}_{safe}")
    with open(dest, "wb") as f:
        shutil.copyfileobj(upload.file, f)
    return dest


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
    name = "".join(c for c in body.name if c.isalnum() or c in "_-").strip()
    if not name:
        raise HTTPException(400, "Key name must contain letters or digits.")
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
    priv = str(KEYS_DIR / f"{key_name}_private.pem")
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
    pub = str(KEYS_DIR / f"{key_name}_public.pem")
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
