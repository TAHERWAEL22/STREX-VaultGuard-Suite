"""STREX x VaultGuard Suite - unified local server.

Serves the web dashboard and the JSON API that drives both products:
VaultGuard's file-security engines and STREX's autonomous pentest scans.
"""

from __future__ import annotations

import os
import sys

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from ..paths import BASE_DIR, OUTPUTS_DIR, ensure_dirs
from . import dashboard_api, strex_api, vault_api

WEB_DIR = BASE_DIR / "suite" / "web"

app = FastAPI(title="STREX x VaultGuard Suite", version="1.0.0")

app.include_router(dashboard_api.router)
app.include_router(vault_api.router)
app.include_router(strex_api.router)


@app.on_event("startup")
def _startup():
    ensure_dirs()


@app.get("/api/health")
def health():
    return {"ok": True}


@app.get("/api/download/{name}")
def download(name: str):
    if "/" in name or ".." in name:
        raise HTTPException(400, "Bad file name.")
    path = OUTPUTS_DIR / name
    if not path.is_file():
        raise HTTPException(404, "File not found.")
    return FileResponse(str(path), filename=name)


app.mount("/", StaticFiles(directory=str(WEB_DIR), html=True), name="web")


def main():
    import uvicorn

    ensure_dirs()
    port = int(os.environ.get("SV_SUITE_PORT", "8787"))
    print(f"\n  STREX x VaultGuard Suite")
    print(f"  Open your browser at: http://127.0.0.1:{port}\n")
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")


if __name__ == "__main__":
    sys.exit(main())
