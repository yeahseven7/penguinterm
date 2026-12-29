"""Regression tests for H2: layered login rate limiting and off-loop PBKDF2."""
import asyncio
import os
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("PENGUINTERM_DATA_DIR", tempfile.mkdtemp(prefix="penguinterm-test-"))

from backend import authentication, main, security
from backend.authentication import AuthService, PasswordHashBusy, run_auth_operation
from backend.db import Database
from backend.main import SlidingWindowLimiter, check_login_rate_limits, normalize_client_ip


def _ensure_owner(client):
    status = client.get("/api/auth/status").json()
    if status["setup_required"]:
        r = client.post("/api/auth/setup", json={"username": "owner", "password": "password123"})
        assert r.status_code == 200, r.text
        return r.json()["token"]
    r = client.post("/api/auth/login", json={"username": "owner", "password": "password123"})
    assert r.status_code == 200, r.text
    return r.json()["token"]


# ---------------------------------------------------------------------------
# Sliding window limiter behavior
# ---------------------------------------------------------------------------
def test_account_limit_same_ip():
    now = 1_000.0
    for _ in range(main.LOGIN_ACCOUNT_MAX_ATTEMPTS):
        assert check_login_rate_limits("10.0.0.1", "alice", now)[0] is True
    allowed, retry_after = check_login_rate_limits("10.0.0.1", "alice", now)
    assert allowed is False
    assert retry_after == main.LOGIN_WINDOW_SECONDS


def test_username_rotation_triggers_ip_limit():
    now = 1_000.0
    for i in range(main.LOGIN_IP_MAX_ATTEMPTS):
        allowed, _ = check_login_rate_limits("10.0.0.1", f"user{i}", now)
        assert allowed is True
    allowed, retry_after = check_login_rate_limits("10.0.0.1", "fresh-name", now)
    assert allowed is False
    assert 1 <= retry_after <= main.LOGIN_WINDOW_SECONDS


def test_account_limit_across_multiple_ips():
    now = 1_000.0
    for i in range(main.LOGIN_ACCOUNT_MAX_ATTEMPTS):
        assert check_login_rate_limits(f"192.0.2.{i}", "target", now)[0] is True
    allowed, retry_after = check_login_rate_limits("198.51.100.77", "target", now)
    assert allowed is False
    assert retry_after >= 1


def test_different_ips_do_not_share_limits():
    now = 1_000.0
    for i in range(main.LOGIN_IP_MAX_ATTEMPTS):
        assert check_login_rate_limits("203.0.113.1", f"a{i}", now)[0] is True
    assert check_login_rate_limits("203.0.113.1", "a-extra", now)[0] is False
    for i in range(main.LOGIN_IP_MAX_ATTEMPTS):
        assert check_login_rate_limits("203.0.113.2", f"b{i}", now)[0] is True


def test_window_expiry_restores_access_and_retry_after_counts_down():
    start = 1_000.0
    for _ in range(main.LOGIN_ACCOUNT_MAX_ATTEMPTS):
        assert check_login_rate_limits("10.0.0.1", "alice", start)[0] is True
    allowed, retry_after = check_login_rate_limits("10.0.0.1", "alice", start + 40)
    assert allowed is False
    assert retry_after == 20
    allowed, _ = check_login_rate_limits("10.0.0.1", "alice",
                                         start + main.LOGIN_WINDOW_SECONDS + 0.001)
    assert allowed is True


def test_limiter_stays_bounded_under_many_keys():
    limiter = SlidingWindowLimiter(limit=5, window_seconds=60, max_keys=64)
    now = 5_000.0
    for i in range(10_000):
        limiter.allow(f"key-{i}", now)
        assert len(limiter) <= 64
    assert len(limiter) == 64


def test_concurrent_attempts_cannot_exceed_limit():
    barrier = threading.Barrier(20)
    now = 2_000.0

    def worker(_):
        barrier.wait(timeout=5)
        return check_login_rate_limits("10.9.9.9", "spray", now)[0]

    with ThreadPoolExecutor(max_workers=20) as pool:
        results = list(pool.map(worker, range(20)))
    assert results.count(True) == main.LOGIN_ACCOUNT_MAX_ATTEMPTS
    assert results.count(False) == 20 - main.LOGIN_ACCOUNT_MAX_ATTEMPTS


def test_ipv4_and_ipv6_are_normalized():
    assert normalize_client_ip("::ffff:192.0.2.10") == "192.0.2.10"
    assert normalize_client_ip("2001:0DB8:0:0:0:0:0:1") == "2001:db8::1"
    assert normalize_client_ip("[2001:db8::1]") == "2001:db8::1"
    assert normalize_client_ip("fe80::1%eth0") == "fe80::1"
    assert normalize_client_ip("not-an-ip") == "not-an-ip"

    now = 3_000.0
    for i in range(main.LOGIN_IP_MAX_ATTEMPTS):
        spelling = "2001:0DB8:0:0::1" if i % 2 else "2001:db8::1"
        assert check_login_rate_limits(spelling, f"v{i}", now)[0] is True
    assert check_login_rate_limits("2001:db8::1", "v-extra", now)[0] is False

    now = 4_000.0
    for i in range(main.LOGIN_IP_MAX_ATTEMPTS):
        spelling = "::ffff:10.0.0.9" if i % 2 else "10.0.0.9"
        assert check_login_rate_limits(spelling, f"m{i}", now)[0] is True
    assert check_login_rate_limits("10.0.0.9", "m-extra", now)[0] is False


# ---------------------------------------------------------------------------
# Password hashing off the event loop
# ---------------------------------------------------------------------------
@pytest.mark.anyio
async def test_password_verification_runs_off_event_loop_thread():
    loop_thread = threading.get_ident()
    seen = {}

    def record_thread():
        seen["thread"] = threading.get_ident()
        return "ok"

    assert await run_auth_operation(record_thread) == "ok"
    assert seen["thread"] != loop_thread

    db = Database(tempfile.mkdtemp() + "/t.db")
    try:
        password_hash, salt = security.hash_password("password123")
        db.setup_owner("owner", password_hash, salt)
        auth = AuthService(db)
        result = await run_auth_operation(auth.login, "owner", "password123")
        assert result is not None
        assert result[1]["username"] == "owner"
    finally:
        db.close()


@pytest.mark.anyio
async def test_slow_password_verification_does_not_block_event_loop(monkeypatch):
    db = Database(tempfile.mkdtemp() + "/t.db")
    try:
        password_hash, salt = security.hash_password("password123")
        db.setup_owner("owner", password_hash, salt)
        auth = AuthService(db)

        started = threading.Event()
        release = threading.Event()

        def slow_verify(*_a, **_kw):
            started.set()
            release.wait(5)
            return False

        monkeypatch.setattr(security, "verify_password", slow_verify)
        task = asyncio.create_task(run_auth_operation(auth.login, "owner", "wrongpass"))
        for _ in range(500):
            if started.is_set():
                break
            await asyncio.sleep(0.01)
        assert started.is_set()

        ticks = 0
        for _ in range(5):
            ticks += 1
            await asyncio.sleep(0.005)
        assert ticks == 5
        assert not task.done()

        release.set()
        assert await task is None
    finally:
        db.close()


# ---------------------------------------------------------------------------
# HTTP authentication behavior
# ---------------------------------------------------------------------------
def test_rate_limited_login_returns_retry_after_and_stops_hashing(monkeypatch):
    with TestClient(main.app) as client:
        _ensure_owner(client)
        calls = []

        def fake_verify(*_a, **_kw):
            calls.append(1)
            return False

        monkeypatch.setattr(security, "verify_password", fake_verify)
        for _ in range(main.LOGIN_ACCOUNT_MAX_ATTEMPTS):
            r = client.post("/api/auth/login",
                            json={"username": "ghost-account", "password": "wrong-password"})
            assert r.status_code == 401
            assert r.json()["detail"] == "Invalid username or password"
        blocked = client.post("/api/auth/login",
                              json={"username": "ghost-account", "password": "wrong-password"})
        assert blocked.status_code == 429
        assert blocked.json()["detail"] == "Too many login attempts — wait a minute"
        retry_after = int(blocked.headers["Retry-After"])
        assert 1 <= retry_after <= main.LOGIN_WINDOW_SECONDS
        assert len(calls) == main.LOGIN_ACCOUNT_MAX_ATTEMPTS


def test_unknown_username_and_wrong_password_are_indistinguishable():
    with TestClient(main.app) as client:
        _ensure_owner(client)
        wrong_password = client.post("/api/auth/login",
                                     json={"username": "owner", "password": "wrong-password"})
        unknown_user = client.post("/api/auth/login",
                                   json={"username": "no-such-user-xyz", "password": "wrong-password"})
        assert wrong_password.status_code == unknown_user.status_code == 401
        assert wrong_password.json() == unknown_user.json()


def test_successful_login_and_password_change_flows():
    with TestClient(main.app) as client:
        owner_token = _ensure_owner(client)
        headers = {"Authorization": f"Bearer {owner_token}"}
        username = f"flow-{int(time.time() * 1000) % 100000000}"
        created = client.post("/api/users", headers=headers,
                              json={"username": username, "password": "initial-pass-1",
                                    "role": "viewer"})
        assert created.status_code == 200, created.text

        login = client.post("/api/auth/login",
                            json={"username": username, "password": "initial-pass-1"})
        assert login.status_code == 200, login.text
        token = login.json()["token"]

        changed = client.post("/api/auth/change-password",
                              headers={"Authorization": f"Bearer {token}"},
                              json={"new_password": "changed-pass-2"})
        assert changed.status_code == 200, changed.text

        old_password = client.post("/api/auth/login",
                                   json={"username": username, "password": "initial-pass-1"})
        assert old_password.status_code == 401
        new_password = client.post("/api/auth/login",
                                   json={"username": username, "password": "changed-pass-2"})
        assert new_password.status_code == 200
        assert new_password.json()["token"]


# ---------------------------------------------------------------------------
# Setup / invite validation happens before PBKDF2
# ---------------------------------------------------------------------------
def test_invalid_setup_does_not_trigger_password_hashing(monkeypatch):
    with TestClient(main.app) as client:
        _ensure_owner(client)
        calls = []

        def boom(*_a, **_kw):
            calls.append(1)
            raise AssertionError("PBKDF2 must not run for an already-completed setup")

        monkeypatch.setattr(security, "hash_password", boom)
        monkeypatch.setattr(security, "verify_password", boom)
        for i in range(5):
            r = client.post("/api/auth/setup",
                            json={"username": f"attacker{i}", "password": "long-enough-pw"})
            assert r.status_code == 409
            assert "already exists" in r.json()["detail"]
        assert calls == []


def test_setup_owner_checks_existing_owner_before_hashing(monkeypatch):
    db = Database(tempfile.mkdtemp() + "/t.db")
    try:
        password_hash, salt = security.hash_password("password123")
        db.setup_owner("owner", password_hash, salt)
        calls = []
        monkeypatch.setattr(security, "hash_password",
                            lambda *_a, **_kw: calls.append(1) or ("x", "y"))
        with pytest.raises(RuntimeError):
            AuthService(db).setup_owner("other", "password123")
        assert calls == []
    finally:
        db.close()


def test_invalid_invite_never_triggers_password_hashing(monkeypatch):
    with TestClient(main.app) as client:
        _ensure_owner(client)
        calls = []

        def boom(*_a, **_kw):
            calls.append(1)
            raise AssertionError("PBKDF2 must not run for an invalid invite")

        monkeypatch.setattr(security, "hash_password", boom)
        monkeypatch.setattr(security, "verify_password", boom)
        for i in range(3):
            r = client.post("/api/auth/register-with-invite",
                            json={"invite_token": f"bogus-token-{i}",
                                  "username": f"inv{i}", "password": "password123"})
            assert r.status_code == 403

        main.db.create_invite("expired-invite-token", "viewer", None, 1,
                              time.time() - 10, None)
        expired = client.post("/api/auth/register-with-invite",
                              json={"invite_token": "expired-invite-token",
                                    "username": "expired-user", "password": "password123"})
        assert expired.status_code == 403

        main.db.create_invite("used-invite-token", "viewer", None, 1,
                              time.time() + 3600, None)
        main.db.consume_invite("used-invite-token")
        used = client.post("/api/auth/register-with-invite",
                           json={"invite_token": "used-invite-token",
                                 "username": "used-user", "password": "password123"})
        assert used.status_code == 403
        assert calls == []


def test_valid_invite_registers_and_hashes_once(monkeypatch):
    with TestClient(main.app) as client:
        owner_token = _ensure_owner(client)
        invite = client.post("/api/invites",
                             headers={"Authorization": f"Bearer {owner_token}"},
                             json={"role": "viewer", "max_uses": 1, "expires_hours": 1})
        assert invite.status_code == 200, invite.text
        token = invite.json()["token"]

        calls = []
        real_hash = security.hash_password

        def counting(password, *args, **kwargs):
            calls.append(1)
            return real_hash(password, *args, **kwargs)

        monkeypatch.setattr(security, "hash_password", counting)
        username = f"invited-{int(time.time() * 1000) % 100000000}"
        r = client.post("/api/auth/register-with-invite",
                        json={"invite_token": token, "username": username,
                              "password": "password123"})
        assert r.status_code == 200, r.text
        assert len(calls) == 1
        login = client.post("/api/auth/login",
                            json={"username": username, "password": "password123"})
        assert login.status_code == 200


# ---------------------------------------------------------------------------
# Bounded admission for all password-hashing operations
# ---------------------------------------------------------------------------
@pytest.mark.anyio
async def test_password_hash_admission_is_bounded(monkeypatch):
    monkeypatch.setattr(authentication, "PASSWORD_HASH_CONCURRENCY", 1)
    monkeypatch.setattr(authentication, "PASSWORD_HASH_MAX_WAITING", 1)
    release = threading.Event()
    started = threading.Event()

    def blocker():
        started.set()
        release.wait(5)
        return "done"

    first = asyncio.create_task(run_auth_operation(blocker))
    for _ in range(500):
        if started.is_set():
            break
        await asyncio.sleep(0.01)
    assert started.is_set()
    second = asyncio.create_task(run_auth_operation(blocker))
    for _ in range(500):
        if authentication._password_hash_gate._admitted == 2:
            break
        await asyncio.sleep(0.01)
    assert authentication._password_hash_gate._admitted == 2
    with pytest.raises(PasswordHashBusy):
        await run_auth_operation(blocker)
    release.set()
    assert await first == "done"
    assert await second == "done"

    handler = main.app.exception_handlers[PasswordHashBusy]
    response = await handler(None, PasswordHashBusy("Password hashing is busy — try again shortly"))
    assert response.status_code == 503
    assert response.headers["retry-after"] == "1"


def test_busy_password_gate_surfaces_503(monkeypatch):
    async def busy(*_a, **_kw):
        raise PasswordHashBusy("Password hashing is busy — try again shortly")

    monkeypatch.setattr(main, "run_auth_operation", busy)
    with TestClient(main.app) as client:
        login = client.post("/api/auth/login",
                            json={"username": "someone", "password": "password123"})
        assert login.status_code == 503
        assert login.headers["Retry-After"] == "1"
        invite = client.post("/api/auth/register-with-invite",
                             json={"invite_token": "whatever", "username": "someone2",
                                   "password": "password123"})
        assert invite.status_code == 503
        setup = client.post("/api/auth/setup",
                            json={"username": "newowner", "password": "password123"})
        assert setup.status_code == 503


@pytest.mark.anyio
async def test_cancellation_does_not_release_hash_capacity(monkeypatch):
    monkeypatch.setattr(authentication, "PASSWORD_HASH_CONCURRENCY", 1)
    monkeypatch.setattr(authentication, "PASSWORD_HASH_MAX_WAITING", 0)
    release = threading.Event()
    started = threading.Event()

    def blocker():
        started.set()
        release.wait(5)
        return "done"

    requesting = asyncio.create_task(run_auth_operation(blocker))
    for _ in range(500):
        if started.is_set():
            break
        await asyncio.sleep(0.01)
    assert started.is_set()

    requesting.cancel()
    with pytest.raises(asyncio.CancelledError):
        await requesting

    # The worker thread is still running, so its slot must stay occupied.
    assert authentication._password_hash_gate._admitted == 1
    with pytest.raises(PasswordHashBusy):
        await run_auth_operation(blocker)

    release.set()
    for _ in range(500):
        if authentication._password_hash_gate._admitted == 0:
            break
        await asyncio.sleep(0.01)
    assert authentication._password_hash_gate._admitted == 0
    assert await run_auth_operation(lambda: "ok") == "ok"
