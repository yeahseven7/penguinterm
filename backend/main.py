"""PenguinTerm FastAPI application and WebSocket gateway.

Run:
    python -m backend.main                # uses configured host/port/TLS
    python -m backend.main --port 8443
"""
from __future__ import annotations

import argparse
import asyncio
import contextlib
import io
import ipaddress
import logging
import math
import json
import os
import platform
import re
import socket
import sys
import threading
import time
from collections import OrderedDict, deque
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fastapi import (
    Depends, FastAPI, File, Header, HTTPException, Request, UploadFile,
    WebSocket, WebSocketDisconnect,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__
from .authentication import AuthService, PasswordHashBusy, require_role, run_auth_operation
from .compat import translate_line, ensure_compat_shims
from .config import get_config, parse_trusted_proxies, project_root, Config
from .db import Database
from .events import events_bus
from .file_transfer import TransferService, resolve_download_path, sanitize_filename
from .file_transfer.service import PinnedHttpxTransport, transfer_payload_path
from .multiplayer import RoomService
from .networking.diagnostics import collect_diagnostics
from .permissions import can_transfer_files
from .security import ensure_shims
from .shells import detect_shells, default_shell
from .terminal import SessionManager

cfg: Config = get_config()
db: Database  # set in lifespan
auth: AuthService
rooms: RoomService
transfers: TransferService
sessions: SessionManager

START_TIME = time.time()
ACTIVE_WS: set[WebSocket] = set()
ACTIVE_WS_USERS: dict[WebSocket, int] = {}
LOGIN_WINDOW_SECONDS = 60
LOGIN_ACCOUNT_MAX_ATTEMPTS = 10
LOGIN_IP_MAX_ATTEMPTS = 30
LOGIN_ATTEMPTS_MAX_KEYS = 4096


class SlidingWindowLimiter:
    """Bounded in-memory sliding-window limiter.

    Attempt timestamps are stored per key. Buckets are kept in last-activity
    order so stale ones are dropped from the front (amortised O(1)), and a
    hard key cap bounds memory under churn. State is per process: multiple
    workers do not share limits.
    """

    def __init__(self, limit: int, window_seconds: float, max_keys: int) -> None:
        self.limit = limit
        self.window = window_seconds
        self.max_keys = max_keys
        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = threading.Lock()

    def __len__(self) -> int:
        return len(self._buckets)

    def clear(self) -> None:
        with self._lock:
            self._buckets.clear()

    def _prune(self, bucket: deque[float], now: float) -> None:
        cutoff = now - self.window
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

    def _evict(self, now: float) -> None:
        cutoff = now - self.window
        while self._buckets:
            key, bucket = next(iter(self._buckets.items()))
            if bucket and bucket[-1] > cutoff:
                break
            self._buckets.pop(key, None)
        while len(self._buckets) >= self.max_keys:
            self._buckets.popitem(last=False)

    def allow(self, key: str, now: float | None = None) -> tuple[bool, int]:
        """Check and record one attempt atomically under the limiter's lock.

        Returns (allowed, retry_after_seconds). Rejected attempts are not
        recorded, so a blocked client cannot extend its own lockout.
        """
        now = time.time() if now is None else now
        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                self._evict(now)
                bucket = deque()
                self._buckets[key] = bucket
            else:
                self._prune(bucket, now)
                self._buckets.move_to_end(key)
            if len(bucket) >= self.limit:
                return False, max(1, math.ceil(bucket[0] + self.window - now))
            bucket.append(now)
            return True, 0


_ip_login_limiter = SlidingWindowLimiter(LOGIN_IP_MAX_ATTEMPTS, LOGIN_WINDOW_SECONDS,
                                         LOGIN_ATTEMPTS_MAX_KEYS)
_account_login_limiter = SlidingWindowLimiter(LOGIN_ACCOUNT_MAX_ATTEMPTS, LOGIN_WINDOW_SECONDS,
                                              LOGIN_ATTEMPTS_MAX_KEYS)
_login_gate_lock = threading.Lock()


@contextlib.asynccontextmanager
async def lifespan(app: FastAPI):
    global db, auth, rooms, transfers, sessions
    install_log_redaction()
    db = Database(cfg.db_path)
    auth = AuthService(db)
    rooms = RoomService(db)
    transfers = TransferService(cfg, db)
    sessions = SessionManager(cfg, db)
    events_bus.bind_loop(asyncio.get_running_loop())
    ensure_shims(cfg.shim_dir)
    ensure_compat_shims(cfg.shim_dir.parent / "compat")
    app.state.db = db
    app.state.auth = auth
    app.state.sessions = sessions
    db.purge_expired_tokens()
    db.log("INFO", f"PenguinTerm {__version__} starting (platform={sys.platform})", "server")
    yield
    db.log("INFO", "PenguinTerm shutting down", "server")
    await asyncio.to_thread(sessions.shutdown_all)
    db.close()


app = FastAPI(title="PenguinTerm", version=__version__, lifespan=lifespan,
              docs_url=None, redoc_url=None, openapi_url=None)


@app.exception_handler(PasswordHashBusy)
async def password_hash_busy_handler(request: Request, exc: PasswordHashBusy):
    return JSONResponse({"detail": str(exc)}, status_code=503, headers={"Retry-After": "1"})


# Same-origin app; no cross-origin API access. (Relay/Tailscale users hit this
# over their private link, still same-origin.)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[], allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "PUT"],
    allow_headers=["Authorization", "Content-Type", "X-Sha256"],
)


@app.middleware("http")
async def upload_body_limit(request: Request, call_next):
    if request.url.path in ("/api/transfer/upload", "/api/transfer/receive"):
        limit = int(cfg.get("max_upload_bytes", 512 * 1024 * 1024)) + 1024 * 1024
        try:
            if int(request.headers.get("content-length", "0")) > limit:
                return JSONResponse({"detail": "Request body exceeds upload limit"}, status_code=413)
        except ValueError:
            return JSONResponse({"detail": "Invalid Content-Length"}, status_code=400)
        received = 0
        receive = request._receive
        async def limited_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    raise HTTPException(413, "Request body exceeds upload limit")
            return message
        request = Request(request.scope, limited_receive)
    return await call_next(request)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self' ws: wss:"
    )
    return response


# ---------------------------------------------------------------------------
# models
# ---------------------------------------------------------------------------
class SetupBody(BaseModel):
    username: str
    password: str


class LoginBody(BaseModel):
    username: str
    password: str


class InviteRegisterBody(BaseModel):
    invite_token: str
    username: str
    password: str


class ChangePasswordBody(BaseModel):
    new_password: str


class CreateUserBody(BaseModel):
    username: str
    password: str
    role: str = "viewer"


class PatchUserBody(BaseModel):
    role: str | None = None
    status: str | None = None


class CreateInviteBody(BaseModel):
    role: str = "viewer"
    max_uses: int = 1
    expires_hours: float | None = 72
    room_id: int | None = None


class CreateRoomBody(BaseModel):
    name: str


class JoinRoomBody(BaseModel):
    code: str


class CreateSessionBody(BaseModel):
    shell_id: str | None = None
    title: str | None = None
    kind: str = Field(default="local", pattern="^(local|shared)$")
    input_mode: str = "all"        # 'all' | 'owner'
    cols: int = 120
    rows: int = 30


class PatchSessionBody(BaseModel):
    title: str | None = None
    input_mode: str | None = None


class SaveServerBody(BaseModel):
    label: str
    host: str
    port: int = 8443
    tls: bool = True
    username: str = ""


class ProbeServerBody(BaseModel):
    host: str
    port: int = 8443
    tls: bool = True


class SharedDirBody(BaseModel):
    path: str
    label: str = ""


class SendToPeerBody(BaseModel):
    server_id: int | None = None
    host: str | None = None
    port: int = 8443
    tls: bool = True
    username: str
    password: str
    path: str


class SettingsPatch(BaseModel):
    values: dict[str, Any]


class ShutdownBody(BaseModel):
    confirm: bool = False


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def token_from_request(request: Request,
                       authorization: str | None = Header(default=None)) -> str:
    if authorization and authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    return request.cookies.get("pt_token", "")


_TOKEN_QUERY_RE = re.compile(
    r"(?i)([?&](?:token|access_token|pt_token|auth|key|secret)=)[^&\s\"']*"
)


def redact_sensitive_urls(value: str) -> str:
    """Replace token-like query parameter values before they can be logged."""
    return _TOKEN_QUERY_RE.sub(r"\1[REDACTED]", value)


class _RedactTokenFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_sensitive_urls(record.msg)
        if isinstance(record.args, tuple):
            record.args = tuple(redact_sensitive_urls(arg) if isinstance(arg, str) else arg
                                for arg in record.args)
        elif isinstance(record.args, dict):
            record.args = {key: redact_sensitive_urls(arg) if isinstance(arg, str) else arg
                           for key, arg in record.args.items()}
        return True


def install_log_redaction() -> None:
    """Attach the token-redacting filter to Uvicorn's loggers (idempotent)."""
    for logger_name in ("uvicorn.access", "uvicorn.error"):
        logger = logging.getLogger(logger_name)
        if not any(isinstance(existing, _RedactTokenFilter) for existing in logger.filters):
            logger.addFilter(_RedactTokenFilter())


def ws_token(ws: WebSocket) -> str:
    """WebSocket session token from the HttpOnly cookie only.

    Query-string credentials are deliberately not accepted: URLs end up in
    access logs, proxy logs and browser history.
    """
    return ws.cookies.get("pt_token", "")


def _normalize_origin(value: str) -> str | None:
    try:
        parsed = urlsplit(value.strip())
        port = parsed.port
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        return None
    if (parsed.username or parsed.password or parsed.path not in ("", "/")
            or parsed.query or parsed.fragment):
        return None
    host = parsed.hostname.lower()
    bracketed = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    netloc = bracketed if port in (None, default_port) else f"{bracketed}:{port}"
    return f"{scheme}://{netloc}"


def _origin_allowed(ws: WebSocket) -> bool:
    """Validate the browser Origin of a WebSocket handshake.

    Accepts the same-host Origin (Host header must be preserved by reverse
    proxies) or an exact match from websocket_allowed_origins. Missing or
    malformed Origins are rejected to prevent cross-site WebSocket hijacking.
    """
    origin = ws.headers.get("origin")
    if not origin:
        return False
    normalized = _normalize_origin(origin)
    if normalized is None:
        return False
    allowed = {_normalize_origin(str(item))
               for item in cfg.get("websocket_allowed_origins", [])}
    if normalized in allowed:
        return True

    host_header = ws.headers.get("host", "").strip()
    if not host_header:
        return False
    try:
        parsed_origin = urlsplit(origin)
        parsed_host = urlsplit("//" + host_header)
    except ValueError:
        return False
    if not parsed_origin.hostname or not parsed_host.hostname:
        return False
    if parsed_origin.hostname.lower() != parsed_host.hostname.lower():
        return False
    origin_port = parsed_origin.port or (443 if parsed_origin.scheme.lower() == "https" else 80)
    return parsed_host.port in (None, origin_port)


async def authenticate_ws(ws: WebSocket) -> dict[str, Any] | None:
    if "token" in ws.query_params or "access_token" in ws.query_params:
        return None
    return auth.authenticate(ws_token(ws))


def close_user_websockets(user_id: int) -> None:
    for ws, connected_user_id in list(ACTIVE_WS_USERS.items()):
        if connected_user_id == user_id:
            try:
                asyncio.get_running_loop().create_task(ws.close(code=4401, reason="Account permissions changed"))
            except RuntimeError:
                pass


def normalize_client_ip(value: str) -> str:
    """Canonicalize an IP for limiter keys (unwraps IPv4-mapped IPv6)."""
    raw = (value or "").strip()
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    raw = raw.split("%", 1)[0]
    try:
        address = ipaddress.ip_address(raw)
    except ValueError:
        return raw.lower() or "unknown"
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return str(address)


def _is_trusted_proxy(ip_text: str, networks) -> bool:
    try:
        address = ipaddress.ip_address(ip_text)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return any(address.version == network.version and address in network
               for network in networks)


def _forwarded_for_values(request_or_ws) -> list[str]:
    headers = getattr(request_or_ws, "headers", None)
    if headers is None:
        return []
    getlist = getattr(headers, "getlist", None)
    if callable(getlist):
        return [str(value) for value in getlist("x-forwarded-for")]
    get = getattr(headers, "get", None)
    if callable(get):
        value = get("x-forwarded-for")
        return [str(value)] if value else []
    return []


def resolve_client_ip(request_or_ws, trusted_proxies=()) -> str:
    """Resolve the effective client IP for an HTTP request or WebSocket.

    The direct peer is always normalized first. X-Forwarded-For is consulted
    only when that peer is inside the configured trusted_proxies networks.
    The chain is parsed right to left: trusted proxy hops are skipped and the
    first valid, untrusted address found is returned immediately, ignoring
    anything further left. A malformed or empty token seen before an untrusted
    address falls back to the direct peer. If every hop is a trusted proxy (or
    there is no header) the direct peer is returned rather than a proxy
    address. X-Real-IP and similar headers are deliberately ignored.
    """
    peer = getattr(request_or_ws, "client", None)
    direct = normalize_client_ip(getattr(peer, "host", None))
    networks = parse_trusted_proxies(trusted_proxies)
    if not networks or not _is_trusted_proxy(direct, networks):
        return direct

    raw = ",".join(_forwarded_for_values(request_or_ws)).strip()
    if not raw:
        return direct

    for part in reversed(raw.split(",")):
        token = part.strip()
        if not token:
            return direct
        try:
            ipaddress.ip_address(token)
        except ValueError:
            return direct
        hop = normalize_client_ip(token)
        if _is_trusted_proxy(hop, networks):
            continue
        return hop
    return direct


def client_ip(request_or_ws) -> str:
    """Effective client IP using this server's trusted_proxies configuration."""
    return resolve_client_ip(request_or_ws, cfg.get("trusted_proxies", []))


def check_login_rate_limits(ip: str, username: str,
                            now: float | None = None) -> tuple[bool, int]:
    """Atomically apply per-IP then per-account login limits.

    Returns (allowed, retry_after_seconds). Per-IP is checked first so
    username spraying cannot reach account lookup or PBKDF2 once one address
    exhausts its budget. Per-account buckets are keyed on the submitted name
    (normalised like the users table), so unknown usernames are limited exactly
    like existing ones and responses do not reveal account existence.
    """
    now = time.time() if now is None else now
    ip_key = normalize_client_ip(ip)
    account_key = username.strip().lower()
    with _login_gate_lock:
        ip_ok, ip_retry = _ip_login_limiter.allow(ip_key, now)
        if not ip_ok:
            return False, ip_retry
        account_ok, account_retry = _account_login_limiter.allow(account_key, now)
        if not account_ok:
            return False, account_retry
        return True, 0


def public_user(user: dict[str, Any]) -> dict[str, Any]:
    return {"id": user["id"], "username": user["username"], "role": user["role"],
            "status": user["status"], "last_seen": user.get("last_seen")}


# ---------------------------------------------------------------------------
# health & auth
# ---------------------------------------------------------------------------
@app.get("/api/health")
async def health():
    return {"ok": True, "service": "PenguinTerm", "version": __version__,
            "platform": sys.platform, "uptime_seconds": int(time.time() - START_TIME)}


@app.get("/api/auth/status")
async def auth_status():
    return {"setup_required": not auth.owner_exists(), "version": __version__}


@app.post("/api/auth/setup")
async def auth_setup(body: SetupBody):
    try:
        user = await run_auth_operation(auth.setup_owner,
                                        body.username.strip(), body.password)
    except RuntimeError as exc:
        raise HTTPException(409, str(exc))
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    token, _ = await run_auth_operation(auth.login,
                                        body.username.strip(), body.password) or (None, None)
    response = JSONResponse({"token": token, "user": public_user(user)})
    response.set_cookie("pt_token", token, httponly=True, samesite="lax",
                        secure=bool(cfg.get("tls")), max_age=60 * 60 * 24 * 14)
    return response


@app.post("/api/auth/login")
async def auth_login(body: LoginBody, request: Request,
                     authorization: str | None = Header(default=None)):
    username = body.username.strip()
    allowed, retry_after = check_login_rate_limits(client_ip(request), username)
    if not allowed:
        raise HTTPException(429, "Too many login attempts — wait a minute",
                            headers={"Retry-After": str(retry_after)})
    result = await run_auth_operation(auth.login, username, body.password)
    if not result:
        db.log("WARN", f"failed login for '{body.username}' from {client_ip(request)}", "auth")
        raise HTTPException(401, "Invalid username or password")
    token, user = result
    response = JSONResponse({"token": token, "user": public_user(user)})
    response.set_cookie("pt_token", token, httponly=True, samesite="lax",
                        secure=bool(cfg.get("tls")), max_age=60 * 60 * 24 * 14)
    return response


@app.post("/api/auth/logout")
async def auth_logout(request: Request,
                      authorization: str | None = Header(default=None)):
    token = token_from_request(request, authorization)
    if token:
        auth.logout(token)
    response = JSONResponse({"ok": True})
    response.delete_cookie("pt_token")
    return response


@app.get("/api/auth/me")
async def auth_me(user: dict = Depends(require_role())):
    return public_user(user)


@app.post("/api/auth/change-password")
async def auth_change_password(body: ChangePasswordBody, request: Request,
                               user: dict = Depends(require_role())):
    try:
        token = await run_auth_operation(auth.change_password, user["id"], body.new_password)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    close_user_websockets(int(user["id"]))
    response = JSONResponse({"ok": True})
    response.set_cookie("pt_token", token, httponly=True, samesite="lax",
                        secure=bool(cfg.get("tls")), max_age=60 * 60 * 24 * 14)
    return response


@app.post("/api/auth/register-with-invite")
async def register_with_invite(body: InviteRegisterBody):
    try:
        user = await run_auth_operation(auth.register_invited_user, body.invite_token,
                                        body.username.strip(), body.password)
    except PasswordHashBusy:
        raise
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    except Exception as exc:
        raise HTTPException(409, f"Could not create account: {exc}")
    if not user:
        raise HTTPException(403, "Invitation is invalid, expired or exhausted")
    token, _ = await run_auth_operation(auth.login,
                                        body.username.strip(), body.password) or (None, None)
    response = JSONResponse({"token": token, "user": public_user(user)})
    response.set_cookie("pt_token", token, httponly=True, samesite="lax",
                        secure=bool(cfg.get("tls")), max_age=60 * 60 * 24 * 14)
    return response


# ---------------------------------------------------------------------------
# users (owner)
# ---------------------------------------------------------------------------
@app.get("/api/users")
async def users_list(user: dict = Depends(require_role("owner"))):
    return {"users": db.list_users()}


@app.post("/api/users")
async def users_create(body: CreateUserBody, user: dict = Depends(require_role("owner"))):
    try:
        created = await run_auth_operation(auth.create_user,
                                           body.username.strip(), body.password, body.role)
    except PasswordHashBusy:
        raise
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    except Exception as exc:
        raise HTTPException(409, f"Could not create user: {exc}")
    return public_user(created)


@app.patch("/api/users/{user_id}")
async def users_patch(user_id: int, body: PatchUserBody,
                      user: dict = Depends(require_role("owner"))):
    target = db.get_user(user_id)
    if not target:
        raise HTTPException(404, "User not found")
    if target["role"] == "owner" and body.role and body.role != "owner":
        raise HTTPException(400, "The owner role cannot be demoted")
    if body.role is not None:
        if body.role == "owner":
            raise HTTPException(422, "The owner role cannot be assigned to additional accounts")
        if body.role not in ("editor", "viewer"):
            raise HTTPException(422, "Invalid role")
    if body.status is not None and body.status not in ("active", "pending", "blocked"):
        raise HTTPException(422, "Invalid status")
    patch: dict[str, Any] = {}
    if body.role is not None:
        patch["role"] = body.role
    if body.status is not None:
        patch["status"] = body.status
    db.update_user(user_id, **patch)
    if patch.get("role") or patch.get("status"):
        close_user_websockets(user_id)
    return public_user(db.get_user(user_id) or {})


@app.delete("/api/users/{user_id}")
async def users_delete(user_id: int, user: dict = Depends(require_role("owner"))):
    target = db.get_user(user_id)
    if target and target["role"] == "owner":
        raise HTTPException(400, "Cannot delete the owner account")
    db.delete_user(user_id)
    close_user_websockets(user_id)
    return {"ok": True}


# ---------------------------------------------------------------------------
# invites & rooms
# ---------------------------------------------------------------------------
@app.get("/api/invites")
async def invites_list(user: dict = Depends(require_role("owner"))):
    return {"invites": db.list_invites()}


@app.post("/api/invites")
async def invites_create(body: CreateInviteBody, request: Request,
                         user: dict = Depends(require_role("owner"))):
    try:
        invite = rooms.create_invite(role=body.role, room_id=body.room_id,
                                     max_uses=body.max_uses,
                                     expires_hours=body.expires_hours,
                                     created_by=user["id"])
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    base = str(request.base_url).rstrip("/")
    invite["url"] = rooms.invite_url(base, invite["token"])
    return invite


@app.delete("/api/invites/{token}")
async def invites_delete(token: str, user: dict = Depends(require_role("owner"))):
    db.delete_invite(token)
    return {"ok": True}


@app.get("/api/rooms")
async def rooms_list(user: dict = Depends(require_role())):
    return {"rooms": db.list_rooms()}


@app.post("/api/rooms")
async def rooms_create(body: CreateRoomBody, user: dict = Depends(require_role("owner"))):
    return rooms.create_room(body.name, created_by=user["id"])


@app.post("/api/rooms/join")
async def rooms_join(body: JoinRoomBody, user: dict = Depends(require_role())):
    try:
        room = rooms.join_room(body.code, user["id"])
    except ValueError as exc:
        raise HTTPException(404, str(exc))
    return room


@app.delete("/api/rooms/{room_id}")
async def rooms_delete(room_id: int, user: dict = Depends(require_role("owner"))):
    db.delete_room(room_id)
    return {"ok": True}


# ---------------------------------------------------------------------------
# system & shells
# ---------------------------------------------------------------------------
@app.get("/api/system")
async def system_info(user: dict = Depends(require_role())):
    shells = await asyncio.to_thread(detect_shells)
    return {
        "platform": sys.platform,
        "os_name": platform.system() or sys.platform,
        "os_release": platform.release(),
        "machine": platform.machine(),
        "hostname": socket.gethostname(),
        "python": platform.python_version(),
        "shells": shells,
        "default_shell": default_shell(shells),
        "version": __version__,
    }


@app.get("/api/shells")
async def shells_list(user: dict = Depends(require_role())):
    return {"shells": await asyncio.to_thread(detect_shells)}


# ---------------------------------------------------------------------------
# sessions
# ---------------------------------------------------------------------------
@app.get("/api/sessions")
async def sessions_list(user: dict = Depends(require_role())):
    return {"sessions": sessions.list_for(user)}


@app.post("/api/sessions")
async def sessions_create(body: CreateSessionBody, user: dict = Depends(require_role())):
    try:
        session = sessions.create(
            shell_id=body.shell_id, title=body.title, kind=body.kind,
            user=user, input_mode=body.input_mode, cols=body.cols, rows=body.rows)
    except PermissionError as exc:
        raise HTTPException(403, str(exc))
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    except RuntimeError as exc:
        raise HTTPException(409, str(exc))
    return sessions.describe(session, user)


@app.patch("/api/sessions/{session_id}")
async def sessions_patch(session_id: str, body: PatchSessionBody,
                         user: dict = Depends(require_role())):
    session = sessions.get(session_id)
    if not session:
        raise HTTPException(404, "Session not found")
    if body.title is not None:
        if session.created_by != user["id"] and user["role"] != "owner":
            raise HTTPException(403, "Not your session")
        session.title = body.title[:120]
    if body.input_mode is not None:
        if user["role"] != "owner":
            raise HTTPException(403, "Only the owner can change input mode")
        session.input_mode = body.input_mode if body.input_mode in ("all", "owner") else "owner"
    return sessions.describe(session, user)


@app.post("/api/sessions/{session_id}/duplicate")
async def sessions_duplicate(session_id: str, user: dict = Depends(require_role())):
    session = sessions.get(session_id)
    if not session:
        raise HTTPException(404, "Session not found")
    try:
        new_session = sessions.create(
            shell_id=session.shell_id, title=f"{session.title} (copy)",
            kind=session.kind, user=user, input_mode=session.input_mode,
            cols=session.cols, rows=session.rows)
    except PermissionError as exc:
        raise HTTPException(403, str(exc))
    except RuntimeError as exc:
        raise HTTPException(409, str(exc))
    return sessions.describe(new_session, user)


@app.delete("/api/sessions/{session_id}")
async def sessions_delete(session_id: str, user: dict = Depends(require_role())):
    session = sessions.get(session_id)
    if not session:
        raise HTTPException(404, "Session not found")
    if not await asyncio.to_thread(sessions.close, session, user):
        raise HTTPException(403, "Not allowed to close this session")
    return {"ok": True}


# ---------------------------------------------------------------------------
# saved servers (friends) & probing
# ---------------------------------------------------------------------------
@app.get("/api/servers")
async def servers_list(user: dict = Depends(require_role())):
    return {"servers": db.list_servers()}


@app.post("/api/servers")
async def servers_add(body: SaveServerBody, user: dict = Depends(require_role("owner", "editor"))):
    host = (body.host or "").strip()
    if not 1 <= int(body.port) <= 65535:
        raise HTTPException(422, "Port must be between 1 and 65535")
    try:
        # Destinations are validated against the same policy as live probes;
        # saved-server rows are never trusted as an SSRF exemption.
        await asyncio.to_thread(_validate_probe_host, host)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    server_id = rooms.add_saved_server(body.label, host, body.port,
                                       body.tls, body.username)
    db.log("INFO", f"saved server '{body.label}' ({host}:{body.port}) added", "net")
    return db.query_one("SELECT * FROM saved_servers WHERE id = ?", (server_id,))


@app.delete("/api/servers/{server_id}")
async def servers_delete(server_id: int, user: dict = Depends(require_role("owner", "editor"))):
    db.remove_server(server_id)
    return {"ok": True}


@app.post("/api/servers/{server_id}/test")
async def servers_test(server_id: int, user: dict = Depends(require_role("owner", "editor"))):
    row = db.query_one("SELECT * FROM saved_servers WHERE id = ?", (server_id,))
    if not row:
        raise HTTPException(404, "Server not found")
    result = await _probe(row["host"], row["port"], bool(row["tls"]))
    db.mark_server(server_id, "online" if result["reachable"] else "offline")
    return result


@app.post("/api/servers/probe")
async def servers_probe(body: ProbeServerBody,
                        user: dict = Depends(require_role("owner", "editor"))):
    try:
        await asyncio.to_thread(_validate_probe_host, body.host)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    return await _probe(body.host, body.port, body.tls)


# Private ranges that are only permitted when the owner explicitly enables
# "allow_private_server_hosts" (LAN, Tailscale 100.64.0.0/10, ZeroTier, IPv6 ULA).
# Loopback, link-local, unspecified, multicast and other non-global ranges
# (documentation, benchmarking, reserved) stay blocked even then.
PRIVATE_SERVER_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("fc00::/7"),
)


def _unmap_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address):
    """Unwrap IPv4-mapped IPv6 so classification uses the IPv4 address."""
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def _probe_destination_blocked(addresses: list[Any], *, allow_private: bool) -> bool:
    """True if any resolved address is prohibited for probing.

    An address is allowed when it is globally routable, or (only with
    allow_private) inside one of PRIVATE_SERVER_NETWORKS. Everything else —
    including loopback, link-local, unspecified, multicast and IPv4-mapped
    forms of those — is rejected.
    """
    for raw_address in addresses:
        address = _unmap_address(raw_address)
        if (address.is_loopback or address.is_link_local or address.is_unspecified
                or address.is_multicast):
            return True
        if address.is_global:
            continue
        explicitly_allowed = allow_private and any(
            address.version == network.version and address in network
            for network in PRIVATE_SERVER_NETWORKS
        )
        if not explicitly_allowed:
            return True
    return False


def _validate_probe_host(host: str, *,
                         allow_private: bool | None = None) -> tuple[str, str | None, str | None]:
    """Validate and resolve a probe/server host.

    Returns (url_host, pinned_ip, sni_host). Literal IP hosts need no pinning
    (pinned_ip/sni_host are None); hostnames are resolved once here and the
    validated address is pinned for the actual connection so a second DNS
    lookup cannot rebind the destination. Every resolved address must pass
    the destination policy; the same policy applies to direct probes, save
    time validation, and saved-server tests.
    """
    if allow_private is None:
        allow_private = bool(cfg.get("allow_private_server_hosts", False))
    value = (host or "").strip()
    if not value:
        raise ValueError("Host is required")
    if any(c in value for c in "/\\@?#") or any(c.isspace() for c in value):
        raise ValueError("Invalid host")
    literal = value
    if value.startswith("[") or value.endswith("]"):
        if not (value.startswith("[") and value.endswith("]")):
            raise ValueError("Invalid host")
        literal = value[1:-1]
    if ":" in literal:
        try:
            address = ipaddress.ip_address(literal)
        except ValueError as exc:
            raise ValueError("Invalid host") from exc
        if address.version != 6:
            raise ValueError("Invalid host")
        addresses = [address]
        url_host = f"[{literal}]"
        literal_host = True
    else:
        try:
            addresses = [ipaddress.ip_address(value)]
            literal_host = True
        except ValueError:
            literal_host = False
            try:
                infos = socket.getaddrinfo(value, None, type=socket.SOCK_STREAM)
            except OSError as exc:
                raise ValueError("Host could not be resolved") from exc
            addresses = []
            for info in infos:
                raw_addr = info[4][0].split("%", 1)[0]
                try:
                    address = ipaddress.ip_address(raw_addr)
                except ValueError:
                    continue
                if address not in addresses:
                    addresses.append(address)
            if not addresses:
                raise ValueError("Host could not be resolved")
        url_host = value
    if _probe_destination_blocked(addresses, allow_private=allow_private):
        raise ValueError("Host destination is not allowed")
    if literal_host:
        return url_host, None, None
    pinned = sorted(addresses, key=lambda item: (item.version, int(item)))[0]
    return url_host, str(pinned), value


async def _probe(host: str, port: int, tls: bool) -> dict[str, Any]:
    """Reachability probe. Only reports what it actually measured."""
    import httpx
    import time as _time

    try:
        url_host, pinned_ip, sni_host = await asyncio.to_thread(_validate_probe_host, host)
    except ValueError as exc:
        return {"reachable": False, "latency_ms": None, "detail": str(exc)}
    scheme = "https" if tls else "http"
    url = f"{scheme}://{url_host}:{int(port)}/api/health"
    verify = bool(cfg.get("probe_tls_verify", False)) if tls else True
    client_kwargs: dict[str, Any] = {"timeout": 5, "follow_redirects": False,
                                     "trust_env": False, "verify": verify}
    if pinned_ip and sni_host:
        client_kwargs["transport"] = PinnedHttpxTransport(sni_host, pinned_ip,
                                                          int(port), verify=verify)
    started = _time.time()
    try:
        async with httpx.AsyncClient(**client_kwargs) as client:
            resp = await client.get(url)
        elapsed = int((_time.time() - started) * 1000)
        if resp.status_code == 200:
            data = resp.json()
            if isinstance(data, dict) and data.get("service") == "PenguinTerm":
                return {"reachable": True, "latency_ms": elapsed,
                        "service": "PenguinTerm",
                        "version": data.get("version"),
                        "platform": data.get("platform")}
            return {"reachable": False, "latency_ms": elapsed,
                    "detail": "Port is open but it is not a PenguinTerm server"}
        return {"reachable": False, "latency_ms": elapsed,
                "detail": f"HTTP {resp.status_code}"}
    except Exception as exc:
        return {"reachable": False, "latency_ms": None,
                "detail": f"Connection failed: {exc.__class__.__name__}"}


# ---------------------------------------------------------------------------
# diagnostics & logs
# ---------------------------------------------------------------------------
@app.get("/api/diagnostics")
async def diagnostics(user: dict = Depends(require_role("owner"))):
    return await asyncio.to_thread(collect_diagnostics, cfg,
                                   active_connections=len(ACTIVE_WS))


@app.get("/api/logs")
async def logs_list(limit: int = 200, user: dict = Depends(require_role("owner"))):
    return {"logs": db.recent_logs(limit)}


# ---------------------------------------------------------------------------
# file transfers
# ---------------------------------------------------------------------------
@app.get("/api/transfers")
async def transfers_list(user: dict = Depends(require_role("owner", "editor"))):
    return {"transfers": db.list_transfers(100)}


@app.delete("/api/transfers/{transfer_id}")
async def transfers_delete(transfer_id: int, user: dict = Depends(require_role("owner", "editor"))):
    row = db.query_one("SELECT * FROM transfers WHERE id = ?", (transfer_id,))
    if not row:
        raise HTTPException(404, "Transfer not found")
    # Sent transfers reference the user's original file; only received copies are our payload.
    target = transfer_payload_path(cfg, row)
    if target:
        try:
            target.unlink()
        except OSError:
            pass
    db.execute("DELETE FROM transfers WHERE id = ?", (transfer_id,))
    return {"ok": True}


def _detach_upload_stream(upload: UploadFile):
    """Give the worker an independent handle detached from request cleanup.

    Starlette closes UploadFile.file when the request finishes or is
    cancelled; a worker thread still reading the original object would race
    with that close. os.dup yields a separate descriptor that stays valid
    until the worker closes its own handle.
    """
    try:
        return os.fdopen(os.dup(upload.file.fileno()), "rb")
    except (AttributeError, OSError):
        return io.BytesIO(upload.file.read())


async def _save_upload(upload: UploadFile, filename: str, **kwargs):
    stream = _detach_upload_stream(upload)

    def run_save():
        try:
            return transfers.save_stream(stream, filename, **kwargs)
        finally:
            try:
                stream.close()
            except OSError:
                pass

    return await asyncio.to_thread(run_save)


@app.post("/api/transfer/upload")
async def transfer_upload(request: Request, file: UploadFile = File(...),
                          user: dict = Depends(require_role())):
    if not can_transfer_files(user):
        raise HTTPException(403, "File transfer requires the editor role or above")
    expected = request.headers.get("X-Sha256")
    try:
        result = await _save_upload(file, file.filename or "file",
                                    peer="local-upload", expected_sha256=expected)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    return result


@app.post("/api/transfer/receive")
async def transfer_receive(request: Request, file: UploadFile = File(...),
                           user: dict = Depends(require_role())):
    """Peer-to-peer inbox. The peer authenticates with their own account here."""
    if not can_transfer_files(user):
        raise HTTPException(403, "File transfer requires the editor role or above")
    peer = f"{user['username']}@{client_ip(request)}"
    expected = request.headers.get("X-Sha256")
    try:
        result = await _save_upload(file, file.filename or "file",
                                    peer=peer, expected_sha256=expected)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    db.log("INFO", f"received {result['filename']} from peer {peer}", "transfer")
    return result


@app.get("/api/transfer/download")
async def transfer_download(path: str | None = None, transfer_id: int | None = None,
                            user: dict = Depends(require_role("owner", "editor"))):
    target: Path | None = None
    transfer_row = None
    if transfer_id is not None:
        transfer_row = db.query_one("SELECT * FROM transfers WHERE id = ?", (transfer_id,))
        if not transfer_row:
            raise HTTPException(404, "Transfer not found")
        target = resolve_download_path(cfg, db, transfer_row.get("path") or "")
    elif path:
        target = resolve_download_path(cfg, db, path)
    if target is None:
        raise HTTPException(403, "Path is outside the allowed transfer/shared roots")

    sha = await asyncio.to_thread(transfers.sha256_file, target)
    filename = sanitize_filename(target.name)

    def iterfile():
        with open(target, "rb") as fh:
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                yield chunk

    headers = {
        "Content-Disposition": f'attachment; filename="{filename}"',
        "X-Sha256": sha,
        "Content-Length": str(target.stat().st_size),
    }
    return StreamingResponse(iterfile(), media_type="application/octet-stream",
                             headers=headers)


@app.post("/api/transfer/send-to-peer")
async def transfer_send_to_peer(body: SendToPeerBody,
                                user: dict = Depends(require_role())):
    if not can_transfer_files(user):
        raise HTTPException(403, "File transfer requires the editor role or above")
    target = resolve_download_path(cfg, db, body.path)
    if target is None:
        raise HTTPException(403, "Path is outside the allowed transfer/shared roots")

    host, port, tls = body.host, body.port, body.tls
    if body.server_id is not None:
        row = db.query_one("SELECT * FROM saved_servers WHERE id = ?", (body.server_id,))
        if not row:
            raise HTTPException(404, "Saved server not found")
        host, port, tls = row["host"], row["port"], bool(row["tls"])
    if not host:
        raise HTTPException(422, "A host or server_id is required")

    try:
        result = await transfers.push_to_peer(
            host=host, port=int(port), tls=bool(tls),
            username=body.username, password=body.password,
            source=target, filename=target.name)
    except PermissionError as exc:
        raise HTTPException(403, str(exc))
    except Exception as exc:
        db.log("WARN", f"peer transfer failed: {exc}", "transfer")
        raise HTTPException(502, f"Peer transfer failed: {exc}")
    return result


@app.get("/api/shared-dirs")
async def shared_dirs_list(user: dict = Depends(require_role("owner"))):
    return {"directories": db.list_shared_dirs()}


@app.post("/api/shared-dirs")
async def shared_dirs_add(body: SharedDirBody, user: dict = Depends(require_role("owner"))):
    path = Path(body.path).expanduser()
    if not path.is_dir():
        raise HTTPException(422, "Not a directory")
    resolved = str(path.resolve())
    db.add_shared_dir(resolved, body.label)
    return {"directories": db.list_shared_dirs()}


@app.delete("/api/shared-dirs/{dir_id}")
async def shared_dirs_delete(dir_id: int, user: dict = Depends(require_role("owner"))):
    db.remove_shared_dir(dir_id)
    return {"ok": True}


# ---------------------------------------------------------------------------
# settings & server management
# ---------------------------------------------------------------------------
EDITABLE_SETTINGS = {
    "host", "port", "tls",
    "scrollback_lines", "max_sessions", "max_output_buffer",
    "restricted_mode", "allow_owner_full_shell", "remote_create_sessions",
    "remote_cwd_jail", "remote_cwd_jail_path",
    "max_upload_bytes", "compat_layer", "probe_tls_verify", "allow_private_server_hosts",
    "public_ip_service", "relay_url", "tailscale_enabled", "zerotier_enabled",
    "session_idle_minutes", "log_level",
}
RESTART_REQUIRED = {"host", "port", "tls"}
BOOL_SETTINGS = {
    "tls", "restricted_mode", "allow_owner_full_shell", "remote_create_sessions",
    "compat_layer", "probe_tls_verify", "allow_private_server_hosts",
    "tailscale_enabled", "zerotier_enabled",
}
INT_SETTINGS_RANGES = {
    "port": (1, 65535),
    "scrollback_lines": (100, 100000),
    "max_sessions": (1, 256),
    "max_output_buffer": (10000, None),
    "max_upload_bytes": (1024, None),
    "session_idle_minutes": (0, None),
}
STR_SETTINGS = {
    "host", "remote_cwd_jail", "remote_cwd_jail_path",
    "public_ip_service", "relay_url", "log_level",
}


def validate_setting(key: str, value: Any) -> None:
    if key in BOOL_SETTINGS:
        if not isinstance(value, bool):
            raise HTTPException(422, f"{key} must be a boolean")
        return
    if key in INT_SETTINGS_RANGES:
        if isinstance(value, bool) or not isinstance(value, int):
            raise HTTPException(422, f"{key} must be an integer")
        low, high = INT_SETTINGS_RANGES[key]
        if value < low or (high is not None and value > high):
            raise HTTPException(422, f"{key} is out of range")
        return
    if key in STR_SETTINGS:
        if not isinstance(value, str):
            raise HTTPException(422, f"{key} must be a string")
        if key == "remote_cwd_jail" and value not in ("home", "path", "none"):
            raise HTTPException(422, "remote_cwd_jail must be 'home', 'path' or 'none'")


@app.get("/api/settings")
async def settings_get(user: dict = Depends(require_role("owner"))):
    values = cfg.as_dict()
    return {"settings": {k: values.get(k) for k in sorted(EDITABLE_SETTINGS)},
            "restart_required_keys": sorted(RESTART_REQUIRED)}


@app.put("/api/settings")
async def settings_put(body: SettingsPatch, user: dict = Depends(require_role("owner"))):
    patch = {k: v for k, v in body.values.items() if k in EDITABLE_SETTINGS}
    for key, value in patch.items():
        validate_setting(key, value)
    restart = bool(RESTART_REQUIRED & patch.keys())
    cfg.update(patch)
    db.log("INFO", f"settings updated: {', '.join(sorted(patch)) or '(no changes)'}", "settings")
    return {"ok": True, "restart_required": restart,
            "settings": {k: cfg.get(k) for k in sorted(EDITABLE_SETTINGS)}}


def _resource_usage() -> dict[str, Any]:
    resource = {"cpu_percent": None, "memory_mb": None, "threads": None}
    try:
        import psutil
        proc = psutil.Process()
        resource = {
            "cpu_percent": proc.cpu_percent(interval=0.1),
            "memory_mb": round(proc.memory_info().rss / 1024 / 1024, 1),
            "threads": proc.num_threads(),
        }
    except Exception:
        pass
    return resource


@app.get("/api/server/status")
async def server_status(user: dict = Depends(require_role("owner"))):
    resource = await asyncio.to_thread(_resource_usage)
    return {
        "status": "running",
        "version": __version__,
        "uptime_seconds": int(time.time() - START_TIME),
        "platform": sys.platform,
        "host": cfg.get("host"),
        "port": cfg.get("port"),
        "tls": bool(cfg.get("tls")),
        "active_ws_connections": len(ACTIVE_WS),
        "active_sessions": sum(1 for s in sessions.sessions.values() if not s.exited),
        "total_sessions": len(sessions.sessions),
        "resource": resource,
        "config_path": str(cfg.path),
        "data_dir": str(cfg.path.parent),
    }


@app.post("/api/server/shutdown")
async def server_shutdown(body: ShutdownBody, user: dict = Depends(require_role("owner"))):
    if not body.confirm:
        raise HTTPException(400, "confirm=true is required to stop the server")

    async def _stop() -> None:
        await asyncio.sleep(0.4)
        os._exit(0)

    asyncio.get_running_loop().create_task(_stop())
    db.log("INFO", f"server shutdown requested by {user['username']}", "server")
    return {"ok": True, "detail": "Server is shutting down"}


@app.post("/api/server/restart")
async def server_restart(body: ShutdownBody, user: dict = Depends(require_role("owner"))):
    """Exit nonzero so a service manager (systemd / Scheduled Task) restarts us."""
    if not body.confirm:
        raise HTTPException(400, "confirm=true is required to restart the server")

    async def _stop() -> None:
        await asyncio.sleep(0.4)
        os._exit(75)  # EX_TEMPFAIL — conventional "restart me" code

    asyncio.get_running_loop().create_task(_stop())
    db.log("INFO", f"server restart requested by {user['username']}", "server")
    return {"ok": True, "detail": "Server is restarting"}


# ---------------------------------------------------------------------------
# websockets
# ---------------------------------------------------------------------------
_events_online: dict[str, int] = {}


async def _ws_require_user(ws: WebSocket) -> dict[str, Any] | None:
    if "token" in ws.query_params or "access_token" in ws.query_params:
        await ws.close(code=4401)
        return None
    if not _origin_allowed(ws):
        await ws.close(code=4403)
        return None
    user = await authenticate_ws(ws)
    if not user or user.get("status") != "active":
        await ws.close(code=4401)
        return None
    return user


def _presence_add(username: str) -> None:
    online = _events_online.get(username, 0) + 1
    _events_online[username] = online
    if online == 1:
        events_bus.publish("user_online", {"username": username})


def _presence_remove(username: str) -> None:
    remaining = _events_online.get(username, 0) - 1
    if remaining <= 0:
        _events_online.pop(username, None)
        events_bus.publish("user_offline", {"username": username})
    else:
        _events_online[username] = remaining


async def _wait_for_disconnect(ws: WebSocket) -> None:
    """Resolve once the peer disconnects; client messages are ignored."""
    try:
        while True:
            message = await ws.receive()
            if message["type"] == "websocket.disconnect":
                return
    except (WebSocketDisconnect, RuntimeError):
        return


@app.websocket("/ws/events")
async def ws_events(ws: WebSocket):
    await ws.accept()
    user = await _ws_require_user(ws)
    if not user:
        return
    ACTIVE_WS.add(ws)
    ACTIVE_WS_USERS[ws] = int(user["id"])
    queue = await events_bus.subscribe()
    _presence_add(user["username"])
    watcher = asyncio.create_task(_wait_for_disconnect(ws))
    try:
        await ws.send_text(json.dumps({"event": "hello", "payload":
                                       {"username": user["username"], "role": user["role"]},
                                       "ts": time.time()}))
        while not watcher.done():
            getter = asyncio.create_task(queue.get())
            done, _ = await asyncio.wait({getter, watcher},
                                         return_when=asyncio.FIRST_COMPLETED)
            if getter in done:
                await ws.send_text(json.dumps(getter.result()))
            else:
                getter.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await getter
    except WebSocketDisconnect:
        pass
    except asyncio.CancelledError:
        raise
    except Exception:
        pass
    finally:
        watcher.cancel()
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await watcher
        ACTIVE_WS.discard(ws)
        ACTIVE_WS_USERS.pop(ws, None)
        await events_bus.unsubscribe(queue)
        _presence_remove(user["username"])


@app.websocket("/ws/term/{session_id}")
async def ws_term(ws: WebSocket, session_id: str):
    await ws.accept()
    user = await _ws_require_user(ws)
    if not user:
        return

    session = sessions.get(session_id)
    if session is None:
        await ws.close(code=4404)
        return
    try:
        sub, replay = sessions.attach(session, user)
    except PermissionError:
        await ws.close(code=4403)
        return

    ACTIVE_WS.add(ws)
    ACTIVE_WS_USERS[ws] = int(user["id"])
    db.log("INFO", f"ws attach: {user['username']} -> session {session_id}", "net")

    # session metadata, then replay, then live stream
    await ws.send_text(json.dumps({
        "type": "meta",
        **sessions.describe(session, user),
        "your_role": user["role"],
    }))
    if replay:
        await ws.send_bytes(replay)
    await ws.send_text(json.dumps({"type": "replay_done"}))
    sessions.broadcast_viewers(session)

    async def forward_output():
        try:
            while True:
                item = await sub.queue.get()
                if item is None:
                    await ws.send_text(json.dumps({"type": "exit",
                                                   "exit_code": session.exit_code}))
                    return
                await ws.send_bytes(item)
        except (WebSocketDisconnect, RuntimeError):
            return

    async def forward_ctrl():
        try:
            while True:
                message = await sub.ctrl_queue.get()
                await ws.send_text(json.dumps(message))
        except (WebSocketDisconnect, RuntimeError):
            return

    out_task = asyncio.create_task(forward_output())
    ctrl_task = asyncio.create_task(forward_ctrl())
    compat_enabled = bool(cfg.get("compat_layer", False))

    try:
        while True:
            message = await ws.receive()
            if message["type"] == "websocket.disconnect":
                break
            current_user = auth.authenticate(ws_token(ws))
            if not current_user or current_user.get("status") != "active":
                await ws.close(code=4401)
                break
            user = current_user
            data = message.get("bytes")
            if data is not None:
                ok = await sessions.write(session, user, data)
                if not ok:
                    await ws.send_text(json.dumps({"type": "denied",
                                                   "reason": "Input is not permitted in this session"}))
                continue
            text = message.get("text")
            if not text:
                continue
            try:
                cmd = json.loads(text)
            except json.JSONDecodeError:
                continue
            mtype = cmd.get("type")
            if mtype == "resize":
                try:
                    sessions.resize(session, user, int(cmd.get("cols", 120)), int(cmd.get("rows", 30)))
                except PermissionError:
                    await ws.send_text(json.dumps({"type": "denied", "reason": "Resize is not permitted"}))
                except (TypeError, ValueError):
                    pass
            elif mtype == "ping":
                await ws.send_text(json.dumps({"type": "pong", "ts": time.time()}))
            elif mtype == "complete_command" and compat_enabled:
                # Complete single-line command translation (compat layer).
                line = str(cmd.get("line", ""))
                translated, note = translate_line(line)
                if note:
                    await sessions.write(session, user, (translated + "\r").encode())
                    await ws.send_text(json.dumps({"type": "compat", "note": note}))
                else:
                    await sessions.write(session, user, (line + "\r").encode())
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        out_task.cancel()
        ctrl_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await asyncio.gather(out_task, ctrl_task, return_exceptions=True)
        ACTIVE_WS.discard(ws)
        ACTIVE_WS_USERS.pop(ws, None)
        sessions.detach(session, sub)
        sessions.broadcast_viewers(session)
        db.log("INFO", f"ws detach: {user['username']} <- session {session_id}", "net")


# ---------------------------------------------------------------------------
# static frontend
# ---------------------------------------------------------------------------
FRONTEND_DIR = project_root() / "frontend"
if FRONTEND_DIR.is_dir():
    app.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")


# ---------------------------------------------------------------------------
# entry point
# ---------------------------------------------------------------------------
def main() -> None:
    parser = argparse.ArgumentParser(description="PenguinTerm server")
    parser.add_argument("--host", default=None, help="Override configured bind host")
    parser.add_argument("--port", type=int, default=None, help="Override configured port")
    parser.add_argument("--no-tls", action="store_true", help="Serve plain HTTP (dev only)")
    args = parser.parse_args()

    host = args.host or cfg.get("host", "0.0.0.0")
    port = args.port or int(cfg.get("port", 8443))
    tls_enabled = bool(cfg.get("tls", True)) and not args.no_tls

    import uvicorn

    install_log_redaction()
    ssl_kwargs: dict[str, Any] = {}
    if tls_enabled:
        from .tls import ensure_self_signed
        cert, key = ensure_self_signed(cfg.tls_dir,
                                       host if host not in ("0.0.0.0", "::") else "127.0.0.1")
        ssl_kwargs = {"ssl_certfile": str(cert), "ssl_keyfile": str(key)}

    print(f"PenguinTerm {__version__} — decentralized multiplayer terminal", flush=True)
    print(f"  platform : {sys.platform}", flush=True)
    print(f"  bind     : {host}:{port}  (tls={'yes' if tls_enabled else 'NO — dev mode'})",
          flush=True)
    print(f"  data dir : {cfg.path.parent}", flush=True)

    uvicorn.run(app, host=host, port=port, log_level=str(cfg.get("log_level", "info")).lower(),
                **ssl_kwargs)


if __name__ == "__main__":
    main()
