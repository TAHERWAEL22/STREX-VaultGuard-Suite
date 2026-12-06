"""STREX x VaultGuard Suite - unified local server.

Serves the web dashboard and the JSON API that drives both products:
VaultGuard's file-security engines and STREX's autonomous pentest scans.
"""

from __future__ import annotations

import os
import sys

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from ..paths import BASE_DIR, OUTPUTS_DIR, ensure_dirs
from . import dashboard_api, strex_api, vault_api

WEB_DIR = BASE_DIR / "suite" / "web"

# The suite is a local desktop app. It binds to loopback only, never 0.0.0.0:
# there is no login and no rate limiting, by design, for a single local user.
BIND_HOST = "127.0.0.1"
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}

app = FastAPI(title="STREX x VaultGuard Suite", version="1.0.0")


def _origin_allowed(origin: str, port: int | None) -> bool:
    """True only for the app's own origin (loopback, same port)."""
    from urllib.parse import urlsplit

    try:
        parts = urlsplit(origin)
        origin_port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return False
    if parts.scheme not in ("http", "https"):
        return False
    if (parts.hostname or "").lower() not in LOOPBACK_HOSTS:
        return False
    return port is None or origin_port == port


def _request_port(request: Request) -> int | None:
    """The port the client actually connected to (explicit, else from Host)."""
    if request.url.port:
        return request.url.port
    host = request.headers.get("host", "")
    if ":" in host:
        tail = host.rsplit(":", 1)[1]
        if tail.isdigit():
            return int(tail)
    return 80 if request.url.scheme == "http" else 443


@app.middleware("http")
async def _same_origin_only(request: Request, call_next):
    """Reject browser requests that carry a foreign Origin header.

    Stops another page open in the same browser from posting forms or JSON to
    127.0.0.1:8787. Requests with no Origin (curl, the desktop client itself)
    still work.
    """
    origin = request.headers.get("origin")
    if origin is not None and not _origin_allowed(origin, _request_port(request)):
        return JSONResponse({"detail": "Cross-origin request blocked."}, status_code=403)
    return await call_next(request)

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
    from pathlib import Path

    base = Path(OUTPUTS_DIR).resolve()
    path = (base / (name or "")).resolve()
    if not name or path.parent != base:
        raise HTTPException(400, "Bad file name.")
    if not path.is_file():
        raise HTTPException(404, "File not found.")
    return FileResponse(str(path), filename=path.name)


app.mount("/", StaticFiles(directory=str(WEB_DIR), html=True), name="web")


def main():
    import uvicorn

    ensure_dirs()
    port = int(os.environ.get("SV_SUITE_PORT", "8787"))
    print(f"\n  STREX x VaultGuard Suite")
    print(f"  Open your browser at: http://127.0.0.1:{port}\n")
    uvicorn.run(app, host=BIND_HOST, port=port, log_level="warning")


if __name__ == "__main__":
    sys.exit(main())
