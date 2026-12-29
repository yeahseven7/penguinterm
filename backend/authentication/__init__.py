"""Account management and authentication.

First run creates the OWNER account (the person hosting this server).
Additional accounts are created by the owner with roles:

  OWNER  — full server management, invites, security, permissions
  EDITOR — join authorized shared terminals, execute when permitted, file transfer
  VIEWER — view terminal output only

New remote accounts start as 'pending' until the owner activates them when
`require_approval` is set; by default the owner explicitly creates accounts
and invites, so approval is inherent.
"""
from __future__ import annotations

import asyncio
import os
import time
from typing import Any

from fastapi import Header, HTTPException, Request

from .. import security
from ..db import Database

# Bounded admission for expensive PBKDF2 work: at most
# PASSWORD_HASH_CONCURRENCY jobs run in worker threads and at most
# PASSWORD_HASH_MAX_WAITING more may wait for a slot. Beyond that callers get
# PasswordHashBusy instead of queueing unbounded hashing work.
PASSWORD_HASH_CONCURRENCY = max(2, os.cpu_count() or 1)
PASSWORD_HASH_MAX_WAITING = 16


class PasswordHashBusy(Exception):
    """Raised when the password-hashing gate has no admission capacity."""


class _PasswordHashGate:
    def __init__(self) -> None:
        self._loop: asyncio.AbstractEventLoop | None = None
        self._semaphore: asyncio.Semaphore | None = None
        self._admitted = 0

    def _for_loop(self) -> asyncio.Semaphore:
        loop = asyncio.get_running_loop()
        if self._loop is not loop or self._semaphore is None:
            # asyncio primitives are loop-bound; tests create fresh loops.
            self._loop = loop
            self._semaphore = asyncio.Semaphore(PASSWORD_HASH_CONCURRENCY)
            self._admitted = 0
        return self._semaphore

    async def run(self, func, *args, **kwargs):
        semaphore = self._for_loop()
        max_admitted = PASSWORD_HASH_CONCURRENCY + PASSWORD_HASH_MAX_WAITING
        if self._admitted >= max_admitted:
            raise PasswordHashBusy("Password hashing is busy — try again shortly")
        self._admitted += 1
        try:
            await semaphore.acquire()
        except BaseException:
            self._admitted -= 1
            raise

        worker = asyncio.create_task(asyncio.to_thread(func, *args, **kwargs))

        def _release(done: asyncio.Task) -> None:
            # Runs only when the worker future completes (PBKDF2 has actually
            # finished in its thread), not when the requesting coroutine is
            # cancelled. Consume any stored exception so nothing is left
            # unretrieved if the caller already went away.
            if not done.cancelled():
                done.exception()
            self._admitted -= 1
            semaphore.release()

        worker.add_done_callback(_release)
        # Shield the worker: cancelling the request only cancels the waiter,
        # while the admission slot stays occupied until the thread finishes.
        return await asyncio.shield(worker)


_password_hash_gate = _PasswordHashGate()


async def run_auth_operation(func, *args, **kwargs):
    """Run a synchronous auth operation (PBKDF2 hash/verify) off the event loop.

    The call runs in the default thread pool behind bounded admission:
    at most PASSWORD_HASH_CONCURRENCY jobs execute concurrently and at most
    PASSWORD_HASH_MAX_WAITING more may wait. Excess callers raise
    PasswordHashBusy (mapped to HTTP 503) rather than queueing unlimited
    expensive work. Callers validate inputs/invites and apply the login rate
    limiter before reaching this point.
    """
    return await _password_hash_gate.run(func, *args, **kwargs)


class AuthService:
    def __init__(self, db: Database):
        self.db = db

    # ------------------------------------------------------------------
    def owner_exists(self) -> bool:
        return self.db.query_one("SELECT id FROM users WHERE role='owner' LIMIT 1") is not None

    def setup_owner(self, username: str, password: str) -> dict[str, Any]:
        if len(username) < 2 or len(password) < 8:
            raise ValueError("Username must be ≥2 chars and password ≥8 chars")
        # Reject before PBKDF2 when setup is already complete; the DB insert
        # still re-checks atomically for racing first-run requests.
        if self.owner_exists():
            raise RuntimeError("Owner account already exists")
        password_hash, salt = security.hash_password(password)
        uid = self.db.setup_owner(username, password_hash, salt)
        if uid is None:
            raise RuntimeError("Owner account already exists")
        self.db.log("INFO", f"owner account '{username}' created", "auth")
        return self.db.get_user(uid) or {}

    def login(self, username: str, password: str) -> tuple[str, dict[str, Any]] | None:
        user = self.db.get_user_by_name(username)
        if not user:
            # Run a dummy verification to reduce username enumeration via timing.
            security.verify_password(password, "0" * 64, "00" * 16)
            return None
        if user["status"] == "blocked":
            return None
        if not security.verify_password(password, user["password_hash"], user["salt"]):
            return None
        token = security.new_token()
        self.db.store_token(security.hash_token(token), user["id"],
                            security.TOKEN_TTL_SECONDS, label="web")
        self.db.update_user(user["id"], last_seen=time.time())
        return token, user

    def authenticate(self, token: str) -> dict[str, Any] | None:
        if not token:
            return None
        return self.db.token_user(security.hash_token(token))

    def logout(self, token: str) -> None:
        self.db.revoke_token(security.hash_token(token))

    def invite_available(self, token: str) -> bool:
        invite = self.db.get_invite(token)
        if not invite:
            return False
        if invite["expires_at"] is not None and invite["expires_at"] < time.time():
            return False
        return invite["uses"] < invite["max_uses"]

    def register_invited_user(self, token: str, username: str, password: str) -> dict[str, Any] | None:
        if len(username) < 2 or len(password) < 8:
            raise ValueError("Username must be ≥2 chars and password ≥8 chars")
        # Invalid/expired/exhausted invites must not trigger PBKDF2 work; the
        # DB transaction below still consumes the invite atomically.
        if not self.invite_available(token):
            return None
        password_hash, salt = security.hash_password(password)
        result = self.db.register_invited_user(token, time.time(), username, password_hash, salt)
        if result is None:
            return None
        _, user = result
        self.db.log("INFO", f"user '{username}' registered by invitation", "auth")
        return user

    def create_user(self, username: str, password: str, role: str) -> dict[str, Any]:
        if role not in security.ROLES:
            raise ValueError("Invalid role")
        if role == "owner":
            raise ValueError("The owner role cannot be assigned to additional accounts")
        if len(password) < 8:
            raise ValueError("Password must be ≥8 chars")
        password_hash, salt = security.hash_password(password)
        uid = self.db.create_user(username, password_hash, salt, role=role, status="active")
        self.db.log("INFO", f"user '{username}' created with role {role}", "auth")
        return self.db.get_user(uid) or {}

    def create_invite_account(self, username: str, role: str) -> tuple[str, dict[str, Any]]:
        """Invite flow: create account with a random password we hand back once."""
        password = security.new_token()[:20]
        user = self.create_user(username, password, role)
        return password, user

    def change_password(self, user_id: int, new_password: str) -> str:
        if len(new_password) < 8:
            raise ValueError("Password must be ≥8 chars")
        password_hash, salt = security.hash_password(new_password)
        self.db.update_user(user_id, password_hash=password_hash, salt=salt)
        self.db.revoke_user_tokens(user_id)
        token = security.new_token()
        self.db.store_token(security.hash_token(token), user_id,
                            security.TOKEN_TTL_SECONDS, label="web")
        self.db.log("INFO", f"password changed for user id {user_id}", "auth")
        return token


def require_role(*allowed: str):
    """FastAPI dependency factory enforcing account roles."""
    async def _dep(request: Request,
                   authorization: str | None = Header(default=None)) -> dict[str, Any]:
        auth: AuthService = request.app.state.auth
        token = ""
        if authorization and authorization.lower().startswith("bearer "):
            token = authorization[7:].strip()
        else:
            token = request.cookies.get("pt_token", "")
        user = auth.authenticate(token) if token else None
        if not user:
            raise HTTPException(status_code=401, detail="Authentication required")
        if user["status"] != "active":
            raise HTTPException(status_code=403, detail="Account is not active")
        if allowed and user["role"] not in allowed:
            raise HTTPException(status_code=403, detail="Insufficient permissions")
        return user

    return _dep
