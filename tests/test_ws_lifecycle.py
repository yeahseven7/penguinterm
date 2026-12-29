"""Regression tests for WebSocket lifecycle cleanup and subscriber queues."""
import asyncio
import os
import sys
import tempfile
import threading
import time

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("PENGUINTERM_DATA_DIR", tempfile.mkdtemp(prefix="penguinterm-test-"))

from backend import main
from backend.config import Config
from backend.db import Database
from backend.events import events_bus
from backend.terminal.session_manager import SessionManager, SubscriberQueue


def _owner_token(client):
    status = client.get("/api/auth/status").json()
    if status["setup_required"]:
        r = client.post("/api/auth/setup", json={"username": "owner", "password": "password123"})
    else:
        r = client.post("/api/auth/login", json={"username": "owner", "password": "password123"})
    assert r.status_code == 200, r.text
    return r.json()["token"]


def _make_session_manager():
    tmp = tempfile.mkdtemp()
    db = Database(tmp + "/test.db")
    cfg = Config()
    cfg._values["max_sessions"] = 4
    db.setup_owner("owner", "x", "00" * 16)
    return SessionManager(cfg, db), db


def test_subscriber_queue_bounds_bytes_and_items():
    q = SubscriberQueue(max_items=10, max_bytes=50)
    for i in range(10):
        q.put_nowait(bytes([i]) * 20)
    assert q.queued_bytes <= 50
    assert q.qsize() == 2
    first = asyncio.run(q.get())
    assert first == bytes([8]) * 20
    second = asyncio.run(q.get())
    assert second == bytes([9]) * 20

    small = SubscriberQueue(max_items=3, max_bytes=10_000)
    for i in range(5):
        small.put_nowait(bytes([i]))
    assert small.qsize() == 3
    remaining = []
    while not small.empty():
        remaining.append(asyncio.run(small.get()))
    assert remaining == [b"\x02", b"\x03", b"\x04"]


def test_subscriber_queue_keeps_exit_sentinel_when_full():
    q = SubscriberQueue(max_items=2, max_bytes=10)
    q.put_nowait(b"a" * 8)
    q.put_nowait(b"b" * 8)
    q.put_nowait(b"c" * 8)
    q.put_nowait(None)

    async def drain():
        items = []
        while True:
            item = await q.get()
            if item is None:
                items.append(None)
                break
            items.append(item)
        return items

    drained = asyncio.run(drain())
    assert drained[-1] is None
    assert drained[:-1] == [b"c" * 8]


def test_session_exit_sentinel_reaches_full_subscriber(monkeypatch):
    monkeypatch.setattr(events_bus, "_loop", None)
    manager, db = _make_session_manager()
    owner = {"id": 1, "username": "owner", "role": "owner", "status": "active"}
    try:
        session = manager.create(shell_id=None, title=None, kind="shared", user=owner)
        sub, _ = manager.attach(session, owner)
        for i in range(5000):
            manager._deliver(session, sub._key, sub, b"x" * 1024)
        assert sub.queue.queued_bytes <= 2_000_000
        manager._handle_exit(session)

        async def drain_until_exit():
            while True:
                item = await sub.queue.get()
                if item is None:
                    return True

        assert asyncio.run(drain_until_exit()) is True
        manager.close(session)
    finally:
        manager.shutdown_all()
        db.close()


def test_close_from_background_thread_delivers_exit_sentinel():
    manager, db = _make_session_manager()
    owner = {"id": 1, "username": "owner", "role": "owner", "status": "active"}
    loop = asyncio.new_event_loop()
    try:
        events_bus.bind_loop(loop)
        session = manager.create(shell_id=None, title=None, kind="shared", user=owner)
        sub, _ = manager.attach(session, owner)

        async def scenario():
            getter = asyncio.create_task(sub.queue.get())
            await asyncio.sleep(0)
            closer = threading.Thread(target=manager.close, args=(session,))
            closer.start()
            closer.join(timeout=5)
            assert not closer.is_alive()
            return await asyncio.wait_for(getter, timeout=5)

        assert loop.run_until_complete(scenario()) is None
    finally:
        events_bus.bind_loop(None)
        manager.shutdown_all()
        db.close()
        loop.close()


def _wait_for(predicate, timeout=2.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


def test_ws_events_disconnect_cleans_up_tracking():
    with TestClient(main.app) as client:
        token = _owner_token(client)
        client.cookies.clear()
        ws_headers = {"cookie": f"pt_token={token}", "origin": "http://testserver"}
        with client.websocket_connect("/ws/events", headers=ws_headers) as ws:
            hello = ws.receive_json()
            assert hello["event"] == "hello"
            assert len(main.ACTIVE_WS) == 1
            assert main._events_online.get("owner") == 1
        assert _wait_for(lambda: not main.ACTIVE_WS and not main._events_online)
        assert not main.ACTIVE_WS
        assert "owner" not in main._events_online


def test_ws_events_presence_counts_across_connections(monkeypatch):
    published = []
    real_publish = main.events_bus.publish

    def record(event, payload=None):
        published.append((event, payload))
        real_publish(event, payload)

    monkeypatch.setattr(main.events_bus, "publish", record)

    with TestClient(main.app) as client:
        owner_token = _owner_token(client)
        r = client.post("/api/users", headers={"Authorization": f"Bearer {owner_token}"},
                        json={"username": "viewer1", "password": "password123", "role": "viewer"})
        assert r.status_code in (200, 409), r.text
        login = client.post("/api/auth/login", json={"username": "viewer1", "password": "password123"})
        assert login.status_code == 200, login.text
        viewer_token = login.json()["token"]
        client.cookies.clear()
        owner_headers = {"cookie": f"pt_token={owner_token}", "origin": "http://testserver"}
        viewer_headers = {"cookie": f"pt_token={viewer_token}", "origin": "http://testserver"}

        with client.websocket_connect("/ws/events", headers=owner_headers) as owner_ws, \
                client.websocket_connect("/ws/events", headers=viewer_headers) as viewer_ws:
            assert owner_ws.receive_json()["event"] == "hello"
            assert viewer_ws.receive_json()["event"] == "hello"
            assert main._events_online.get("owner") == 1
            assert main._events_online.get("viewer1") == 1
            assert ("user_online", {"username": "owner"}) in published
            assert ("user_online", {"username": "viewer1"}) in published

        assert _wait_for(lambda: not main.ACTIVE_WS and not main._events_online)
        assert ("user_offline", {"username": "owner"}) in published
        assert ("user_offline", {"username": "viewer1"}) in published
        assert not main._events_online
        assert not main.ACTIVE_WS
