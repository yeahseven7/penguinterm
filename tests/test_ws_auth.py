"""Regression tests for M4: cookie-only WebSocket auth and Origin validation."""
import io
import json
import logging
import os
import sys
import tempfile
import time

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("PENGUINTERM_DATA_DIR", tempfile.mkdtemp(prefix="penguinterm-test-"))

from backend import main, security
from backend.config import Config, parse_allowed_origins

ORIGIN = {"origin": "http://testserver"}


def _make_user(username, role="viewer"):
    if role == "owner":
        existing_owner = main.db.query_one("SELECT * FROM users WHERE role='owner' LIMIT 1")
        if existing_owner:
            return existing_owner
    user = main.db.get_user_by_name(username)
    if user:
        return user
    password_hash, salt = security.hash_password("password123")
    if role == "owner":
        main.db.setup_owner(username, password_hash, salt)
    else:
        main.db.create_user(username, password_hash, salt, role=role, status="active")
    return main.db.get_user_by_name(username)


def _issue_token(username, ttl=3600):
    user = main.db.get_user_by_name(username)
    assert user is not None, username
    token = security.new_token()
    main.db.store_token(security.hash_token(token), int(user["id"]), ttl)
    return token


def _closed_code(client, url, headers):
    with pytest.raises(WebSocketDisconnect) as exc:
        with client.websocket_connect(url, headers=headers) as ws:
            ws.receive_json()
    return exc.value.code


def test_query_string_token_rejected_on_events_socket():
    with TestClient(main.app) as client:
        owner_name = _make_user("m4owner", "owner")["username"]
        token = _issue_token(owner_name)
        code = _closed_code(client, f"/ws/events?token={token}",
                            {"origin": "http://testserver"})
        assert code == 4401
        # Even with a valid cookie, an explicit query token is rejected.
        code = _closed_code(client, f"/ws/events?token={token}",
                            {"cookie": f"pt_token={token}", "origin": "http://testserver"})
        assert code == 4401


def test_query_string_token_rejected_on_terminal_socket():
    with TestClient(main.app) as client:
        owner_name = _make_user("m4owner", "owner")["username"]
        token = _issue_token(owner_name)
        session = client.post("/api/sessions", headers={"Authorization": f"Bearer {token}"},
                              json={"kind": "local"})
        assert session.status_code == 200, session.text
        sid = session.json()["id"]
        try:
            code = _closed_code(client, f"/ws/term/{sid}?token={token}",
                                {"origin": "http://testserver"})
            assert code == 4401
        finally:
            client.delete(f"/api/sessions/{sid}", headers={"Authorization": f"Bearer {token}"})


def test_cookie_auth_succeeds_on_events_and_terminal_sockets():
    with TestClient(main.app) as client:
        owner_name = _make_user("m4owner", "owner")["username"]
        token = _issue_token(owner_name)
        headers = {"cookie": f"pt_token={token}", "origin": "http://testserver"}

        with client.websocket_connect("/ws/events", headers=headers) as ws:
            hello = ws.receive_json()
            assert hello["event"] == "hello"

        session = client.post("/api/sessions", headers={"Authorization": f"Bearer {token}"},
                              json={"kind": "local"})
        assert session.status_code == 200, session.text
        sid = session.json()["id"]
        try:
            with client.websocket_connect(f"/ws/term/{sid}", headers=headers) as ws:
                meta = ws.receive_json()
                assert meta["type"] == "meta"
        finally:
            client.delete(f"/api/sessions/{sid}", headers={"Authorization": f"Bearer {token}"})


def test_missing_invalid_and_expired_credentials_rejected():
    with TestClient(main.app) as client:
        owner_name = _make_user("m4owner", "owner")["username"]
        valid_token = _issue_token(owner_name)
        expired_token = security.new_token()
        user = main.db.get_user_by_name(owner_name)
        main.db.store_token(security.hash_token(expired_token), int(user["id"]), -10)

        assert _closed_code(client, "/ws/events", dict(ORIGIN)) == 4401
        assert _closed_code(client, "/ws/events",
                            {"cookie": "pt_token=not-a-real-token", **ORIGIN}) == 4401
        assert _closed_code(client, "/ws/events",
                            {"cookie": f"pt_token={expired_token}", **ORIGIN}) == 4401

        session = client.post("/api/sessions", headers={"Authorization": f"Bearer {valid_token}"},
                              json={"kind": "local"})
        sid = session.json()["id"]
        try:
            assert _closed_code(client, f"/ws/term/{sid}",
                                {"cookie": "pt_token=invalid", **ORIGIN}) == 4401
            assert _closed_code(client, f"/ws/term/{sid}",
                                {"cookie": f"pt_token={expired_token}", **ORIGIN}) == 4401
        finally:
            client.delete(f"/api/sessions/{sid}",
                          headers={"Authorization": f"Bearer {valid_token}"})


def test_disallowed_origins_rejected_and_allowlist_works(monkeypatch):
    with TestClient(main.app) as client:
        owner_name = _make_user("m4owner", "owner")["username"]
        token = _issue_token(owner_name)
        cookie = {"cookie": f"pt_token={token}"}

        assert _closed_code(client, "/ws/events",
                            {**cookie, "origin": "http://evil.example"}) == 4403
        assert _closed_code(client, "/ws/events", cookie) == 4403
        assert _closed_code(client, "/ws/events", {**cookie, "origin": "not-an-origin"}) == 4403

        monkeypatch.setitem(main.cfg._values, "websocket_allowed_origins",
                            ["https://allowed.example"])
        allowed = {**cookie, "origin": "https://allowed.example"}
        with client.websocket_connect("/ws/events", headers=allowed) as ws:
            assert ws.receive_json()["event"] == "hello"


def test_unauthorized_user_cannot_attach_to_another_users_session():
    with TestClient(main.app) as client:
        owner_name = _make_user("m4owner", "owner")["username"]
        _make_user("m4intruder", "viewer")
        owner_token = _issue_token(owner_name)
        intruder_token = _issue_token("m4intruder")

        session = client.post("/api/sessions", headers={"Authorization": f"Bearer {owner_token}"},
                              json={"kind": "local"})
        assert session.status_code == 200, session.text
        sid = session.json()["id"]
        try:
            headers = {"cookie": f"pt_token={intruder_token}", "origin": "http://testserver"}
            assert _closed_code(client, f"/ws/term/{sid}", headers) == 4403
        finally:
            client.delete(f"/api/sessions/{sid}",
                          headers={"Authorization": f"Bearer {owner_token}"})


def test_sensitive_query_parameters_are_redacted_in_logs():
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    logger = logging.getLogger("uvicorn.access")
    old_level = logger.level
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    main.install_log_redaction()
    try:
        logger.info('%s - "%s %s HTTP/%s" %d', "127.0.0.1:1234", "GET",
                    "/ws/events?token=top-secret-token&x=1", "1.1", 403)
        logger.info("GET /ws/term/abc?access_token=another-secret&pt_token=third-secret")
        logger.info("GET /ws/events?foo=bar")
    finally:
        logger.removeHandler(handler)
        logger.setLevel(old_level)
    text = stream.getvalue()
    assert "top-secret-token" not in text
    assert "another-secret" not in text
    assert "third-secret" not in text
    assert "foo=bar" in text
    assert "[REDACTED]" in text


def test_parse_allowed_origins_validation(tmp_path):
    assert parse_allowed_origins(["https://Example.com:443/", "http://localhost:3000"]) == (
        "https://example.com", "http://localhost:3000")
    for bad in ("https://example.com", ["*"], ["https://example.com/path"],
                ["https://user@example.com"], ["ftp://example.com"], [""], [42], None):
        with pytest.raises(ValueError):
            parse_allowed_origins(bad)

    bad_path = tmp_path / "bad.json"
    bad_path.write_text(json.dumps({"websocket_allowed_origins": ["*"]}), encoding="utf-8")
    with pytest.raises(ValueError) as exc:
        Config(path=bad_path)
    assert "websocket_allowed_origins" in str(exc.value)
