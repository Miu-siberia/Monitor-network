import asyncio
import base64
import hashlib
import hmac
import logging
import os
import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from .poller import Monitor

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"),
                    format="%(asctime)s %(levelname)s %(message)s")

CONFIG = Path(os.getenv("DUATAC_CONFIG", "/config/config.yaml"))
DATA = Path(os.getenv("DUATAC_DATA", "/data"))
STATIC = Path(__file__).parent / "static"
USER, PASS = os.getenv("DUATAC_USER"), os.getenv("DUATAC_PASS")
AUTH = bool(USER and PASS)
COOKIE, SESSION_DAYS = "duatac_session", 7
# Khóa ký phiên: cố định theo user/pass (+ DUATAC_SECRET nếu có) để không bị đăng xuất khi restart
KEY = hashlib.sha256(f"{USER}:{PASS}:{os.getenv('DUATAC_SECRET', '')}".encode()).digest()
PUBLIC = ("/healthz", "/api/auth", "/api/login", "/api/logout", "/static/")

monitor = Monitor(CONFIG, DATA)


def make_token(user):
    exp = str(int(time.time()) + SESSION_DAYS * 86400)
    sig = hmac.new(KEY, f"{user}|{exp}".encode(), hashlib.sha256).hexdigest()
    return base64.urlsafe_b64encode(f"{user}|{exp}|{sig}".encode()).decode()


def check_token(tok):
    try:
        user, exp, sig = base64.urlsafe_b64decode(tok.encode()).decode().split("|")
        good = hmac.new(KEY, f"{user}|{exp}".encode(), hashlib.sha256).hexdigest()
        return hmac.compare_digest(sig, good) and int(exp) > time.time() and user == USER
    except Exception:
        return False


def check_basic(h):
    if not h.startswith("Basic "):
        return False
    try:
        u, _, p = base64.b64decode(h[6:]).decode().partition(":")
        return secrets.compare_digest(u, USER) and secrets.compare_digest(p, PASS)
    except Exception:
        return False


def authed(request: Request):
    if not AUTH:
        return True
    return check_token(request.cookies.get(COOKIE, "")) or check_basic(request.headers.get("authorization", ""))


@asynccontextmanager
async def lifespan(app):
    task = asyncio.create_task(monitor.run())
    yield
    task.cancel()


app = FastAPI(title="Dừa Tắc", lifespan=lifespan, docs_url=None, redoc_url=None)


@app.middleware("http")
async def guard(request: Request, call_next):
    p = request.url.path
    if AUTH and p != "/" and not p.startswith(PUBLIC) and not authed(request):
        return JSONResponse({"detail": "Chưa đăng nhập"}, status_code=401)
    return await call_next(request)


app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.get("/")
async def index():
    return FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-cache"})


@app.get("/api/auth")
async def auth_state(request: Request):
    return {"enabled": AUTH, "logged_in": authed(request), "user": USER if AUTH else None}


@app.post("/api/login")
async def login(request: Request):
    body = await request.json()
    u, p = str(body.get("username", "")), str(body.get("password", ""))
    if AUTH and secrets.compare_digest(u, USER) and secrets.compare_digest(p, PASS):
        r = JSONResponse({"ok": True})
        r.set_cookie(COOKIE, make_token(u), max_age=SESSION_DAYS * 86400, httponly=True, samesite="lax",
                     secure=request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https")
        return r
    await asyncio.sleep(1)   # làm chậm dò mật khẩu
    return JSONResponse({"ok": False, "detail": "Sai tên đăng nhập hoặc mật khẩu"}, status_code=401)


@app.post("/api/logout")
async def logout():
    r = JSONResponse({"ok": True})
    r.delete_cookie(COOKIE)
    return r


@app.get("/api/topology")
async def topology():
    return monitor.topology()


@app.get("/api/state")
async def state(hist: int = 0):
    return monitor.snapshot(hist=bool(hist))


@app.get("/api/info")
async def info():
    return {**monitor.info(), "auth": AUTH}


@app.post("/api/scan")
async def scan():
    monitor.scan_now()
    return {"ok": True}


@app.post("/api/discover")
async def discover():
    monitor.discovery.scan_now()
    return {"ok": True}


@app.post("/api/device/{did}")
async def device_alias(did: str, req: Request):
    """Đổi tên / loại / nhóm / chế độ cảnh báo cho thiết bị tự phát hiện."""
    ok = monitor.set_alias(did, await req.json())
    return JSONResponse({"ok": ok}, status_code=200 if ok else 404)


@app.post("/api/layout")
async def save_layout(req: Request):
    body = await req.json()
    monitor.save_layout(body.get("positions") or {})
    return {"ok": True}


@app.delete("/api/layout")
async def reset_layout():
    monitor.reset_layout()
    return {"ok": True}


@app.get("/metrics", response_class=PlainTextResponse)
async def metrics():
    return monitor.prometheus()


@app.get("/healthz")
async def healthz():
    return {"ok": True, "last_poll": monitor.last_poll}
