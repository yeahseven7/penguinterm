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

# Cap how many PBKDF2 jobs can run at once (independent of request volume).
PASSWORD_HASH_CONCURRENCY = max(2, os.cpu_count() or 1)

_hash_gate: tuple[asyncio.AbstractEventLoop, asyncio.Semaphore] | None = None


def _password_hash_semaphore() -> asyncio.Semaphore:
    global _hash_gate
    loop = asyncio.get_running_loop()
    if _hash_gate is None or _hash_gate[0] is not loop:
        _hash_gate = (loop, asyncio.Semaphore(PASSWORD_HASH_CONCURRENCY))
    return _hash_gate[1]


async def run_auth_operation(func, *args, **kwargs):
    """Run a synchronous auth operation (PBKDF2 hash/verify) off the event loop.

    The call runs in the default thread pool while a per-loop semaphore caps
    concurrent PBKDF2 work, so a burst of login requests cannot occupy the
    whole pool or block unrelated coroutines. Callers apply the login rate
    limiter before reaching this point.
    """
    async with _password_hash_semaphore():
        return await asyncio.to_thread(func, *args, **kwargs)


class AuthService:
    def __init__(self, db: Database):
        self.db = db

    # ------------------------------------------------------------------
    def owner_exists(self) -> bool:
        return self.db.query_one("SELECT id FROM users WHERE role='owner' LIMIT 1") is not None

    def setup_owner(self, username: str, password: str) -> dict[str, Any]:
        if len(username) < 2 or len(password) < 8:
            raise ValueError("Username must be ≥2 chars and password ≥8 chars")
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

    def register_invited_user(self, token: str, username: str, password: str) -> dict[str, Any] | None:
        if len(username) < 2 or len(password) < 8:
            raise ValueError("Username must be ≥2 chars and password ≥8 chars")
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
