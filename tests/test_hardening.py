"""Unit tests for backend hardening fixes."""
import os
import sys
import tempfile

import pytest
from fastapi import HTTPException

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("PENGUINTERM_DATA_DIR", tempfile.mkdtemp(prefix="penguinterm-test-"))

from backend import main
from backend.db import Database
from backend.multiplayer import RoomService


@pytest.fixture()
def db(tmp_path):
    database = Database(tmp_path / "test.db")
    yield database
    database.close()


def test_login_limiter_key_normalizes_username():
    assert main.login_limiter_key("10.0.0.1", "owner") == "10.0.0.1:owner"
    assert main.login_limiter_key("10.0.0.1", " owner ") == "10.0.0.1:owner"
    assert main.login_limiter_key("10.0.0.1", "OWNER  ") == "10.0.0.1:owner"
    assert main.login_limiter_key("10.0.0.1", "owner") != main.login_limiter_key("10.0.0.2", "owner")


def test_rate_limit_login_window_and_pruning(monkeypatch):
    clock = [1_000.0]
    monkeypatch.setattr(main.time, "time", lambda: clock[0])
    main._login_attempts.clear()
    try:
        for _ in range(main.LOGIN_MAX_ATTEMPTS):
            assert main.rate_limit_login("ip:user") is True
        assert main.rate_limit_login("ip:user") is False
        clock[0] += main.LOGIN_WINDOW_SECONDS + 1
        assert main.rate_limit_login("ip:user") is True
        assert len(main._login_attempts["ip:user"]) == 1

        for i in range(main.LOGIN_ATTEMPTS_MAX_KEYS + 1):
            assert main.rate_limit_login(f"fresh:{i}") is True
        assert len(main._login_attempts) <= main.LOGIN_ATTEMPTS_MAX_KEYS
        assert "fresh:0" not in main._login_attempts
        assert "ip:user" not in main._login_attempts or len(main._login_attempts) == main.LOGIN_ATTEMPTS_MAX_KEYS
    finally:
        main._login_attempts.clear()


def test_rate_limit_prefers_dropping_expired_buckets(monkeypatch):
    clock = [2_000.0]
    monkeypatch.setattr(main.time, "time", lambda: clock[0])
    main._login_attempts.clear()
    try:
        main._login_attempts["active:old"] = [clock[0]]
        stale_ts = clock[0] - main.LOGIN_WINDOW_SECONDS - 1
        for i in range(main.LOGIN_ATTEMPTS_MAX_KEYS):
            main._login_attempts[f"stale:{i}"] = [stale_ts]
        assert len(main._login_attempts) == main.LOGIN_ATTEMPTS_MAX_KEYS + 1
        assert main.rate_limit_login("active:new") is True
        assert len(main._login_attempts) <= main.LOGIN_ATTEMPTS_MAX_KEYS
        assert "active:old" in main._login_attempts
        assert not any(k.startswith("stale:") for k in main._login_attempts)
    finally:
        main._login_attempts.clear()


def test_create_invite_rejects_owner(db):
    rooms = RoomService(db)
    with pytest.raises(ValueError):
        rooms.create_invite(role="owner", room_id=None, max_uses=1,
                            expires_hours=1, created_by=None)
    invite = rooms.create_invite(role="editor", room_id=None, max_uses=1,
                                 expires_hours=1, created_by=None)
    assert invite["role"] == "editor"


def test_recent_logs_clamps_limit(db):
    for i in range(3):
        db.log("INFO", f"message {i}")
    assert len(db.recent_logs(-1)) == 1
    assert len(db.recent_logs(0)) == 1
    assert len(db.recent_logs(2)) == 2
    assert len(db.recent_logs(100000)) == 3


def test_probe_host_validation_rejects_dangerous_hosts():
    for bad in ("", "   ", "127.0.0.1", "localhost", "::1", "[::1]",
                "169.254.1.1", "0.0.0.0", "host/evil", "user@host",
                "host?x=1", "host#frag", "host name", "example.com:8443",
                "2001:db8::1", "192.168.1.20"):
        with pytest.raises(ValueError):
            main._validate_probe_host(bad)
    assert main._validate_probe_host("2606:4700:4700::1111") == ("[2606:4700:4700::1111]", None, None)
    assert main._validate_probe_host("93.184.216.34") == ("93.184.216.34", None, None)


def test_probe_host_private_requires_explicit_opt_in():
    assert main._validate_probe_host("192.168.1.20", allow_private=True) == ("192.168.1.20", None, None)
    with pytest.raises(ValueError):
        main._validate_probe_host("192.168.1.20", allow_private=False)
    with pytest.raises(ValueError):
        main._validate_probe_host("127.0.0.1", allow_private=True)
    with pytest.raises(ValueError):
        main._validate_probe_host("169.254.1.1", allow_private=True)


def test_probe_hostname_pins_validated_address(monkeypatch):
    monkeypatch.setattr(main.socket, "getaddrinfo", lambda *a, **kw: [
        (2, 1, 6, "", ("93.184.216.34", 0)),
        (2, 1, 6, "", ("93.184.216.35", 0)),
    ])
    assert main._validate_probe_host("example.com") == ("example.com", "93.184.216.34", "example.com")
    monkeypatch.setattr(main.socket, "getaddrinfo", lambda *a, **kw: [
        (2, 1, 6, "", ("127.0.0.1", 0)),
    ])
    with pytest.raises(ValueError):
        main._validate_probe_host("rebind.example")


@pytest.mark.anyio
async def test_probe_reports_rejected_host():
    result = await main._probe("127.0.0.1", 8443, False)
    assert result["reachable"] is False
    assert result["latency_ms"] is None
    assert result["detail"]


def test_validate_setting():
    main.validate_setting("tls", True)
    main.validate_setting("port", 8443)
    main.validate_setting("remote_cwd_jail", "home")
    main.validate_setting("probe_tls_verify", True)
    for key, value in [("tls", "yes"), ("port", "abc"), ("port", 0),
                       ("port", 70000), ("max_sessions", -1),
                       ("max_upload_bytes", -1), ("remote_cwd_jail", "root"),
                       ("log_level", 1)]:
        with pytest.raises(HTTPException):
            main.validate_setting(key, value)
