"""Regression tests for M3: blocking work must not run on the event loop."""
import asyncio
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("PENGUINTERM_DATA_DIR", tempfile.mkdtemp(prefix="penguinterm-test-"))

from backend import main, shells
from backend.config import Config
from backend.db import Database
from backend.events import events_bus
from backend.file_transfer.service import TransferService
from backend.networking import diagnostics as diag
from backend.terminal.session_manager import SessionManager

SAMPLE_SHELL = {"id": "bash", "name": "Bash", "path": "/bin/bash", "kind": "posix",
                "args": ["-i"], "icon": "linux"}


@pytest.fixture(autouse=True)
def _clean_shell_cache():
    shells.invalidate_shell_cache()
    yield
    shells.invalidate_shell_cache()


@pytest.mark.anyio
async def test_dns_resolution_does_not_block_event_loop(monkeypatch):
    loop = asyncio.get_running_loop()
    started = asyncio.Event()
    release = threading.Event()
    worker = {}

    def fake_getaddrinfo(*_args, **_kwargs):
        worker["thread"] = threading.get_ident()
        loop.call_soon_threadsafe(started.set)
        release.wait(5)
        return [(2, 1, 6, "", ("93.184.216.34", 0))]

    monkeypatch.setattr(main.socket, "getaddrinfo", fake_getaddrinfo)

    def fake_transport(hostname, address, port, verify=False):
        def handler(request):
            return httpx.Response(200, json={"service": "PenguinTerm", "version": "1.0",
                                             "platform": "linux"})
        return httpx.MockTransport(handler)

    monkeypatch.setattr(main, "PinnedHttpxTransport", fake_transport)

    task = asyncio.create_task(main._probe("slow.example", 443, True))
    await asyncio.wait_for(started.wait(), 2)
    assert not task.done()
    ticks = 0
    for _ in range(5):
        ticks += 1
        await asyncio.sleep(0)
    assert ticks == 5
    release.set()
    result = await task
    assert result["reachable"] is True
    assert worker["thread"] != threading.get_ident()


@pytest.mark.anyio
async def test_probe_rejection_still_blocks_prohibited_destinations(monkeypatch):
    monkeypatch.setattr(main.socket, "getaddrinfo",
                        lambda *_a, **_k: [(2, 1, 6, "", ("127.0.0.1", 0))])
    result = await main._probe("internal.example", 443, True)
    assert result["reachable"] is False
    assert "not allowed" in result["detail"]


@pytest.mark.anyio
async def test_transfer_download_hashes_off_event_loop(monkeypatch, tmp_path):
    loop = asyncio.get_running_loop()
    started = asyncio.Event()
    release = threading.Event()
    worker = {}
    target = tmp_path / "blob.bin"
    target.write_bytes(b"payload")

    class FakeTransfers:
        def sha256_file(self, path):
            worker["thread"] = threading.get_ident()
            loop.call_soon_threadsafe(started.set)
            release.wait(5)
            return "deadbeef"

    monkeypatch.setattr(main, "transfers", FakeTransfers(), raising=False)
    monkeypatch.setattr(main, "cfg", SimpleNamespace(get=lambda *_a, **_k: None), raising=False)
    monkeypatch.setattr(main, "db", None, raising=False)
    monkeypatch.setattr(main, "resolve_download_path", lambda cfg, db, path: target)

    task = asyncio.create_task(main.transfer_download(path="blob.bin", user={"role": "owner"}))
    await asyncio.wait_for(started.wait(), 2)
    assert not task.done()
    await asyncio.sleep(0)
    release.set()
    response = await task
    assert response.status_code == 200
    assert response.headers["x-sha256"] == "deadbeef"
    assert worker["thread"] != threading.get_ident()


@pytest.mark.anyio
async def test_transfer_upload_saves_off_event_loop(monkeypatch):
    loop = asyncio.get_running_loop()
    started = asyncio.Event()
    release = threading.Event()
    worker = {}

    class FakeTransfers:
        def save_stream(self, stream, filename, *, peer="", max_bytes=None,
                        direction="receive", expected_sha256=None):
            worker["thread"] = threading.get_ident()
            loop.call_soon_threadsafe(started.set)
            release.wait(5)
            return {"id": 1, "path": "/tmp/x", "size": 4, "sha256": "abc",
                    "filename": "a.txt"}

    monkeypatch.setattr(main, "transfers", FakeTransfers(), raising=False)
    request = SimpleNamespace(headers={})
    upload = SimpleNamespace(file=object(), filename="a.txt")
    user = {"role": "editor", "status": "active"}

    task = asyncio.create_task(main.transfer_upload(request, upload, user))
    await asyncio.wait_for(started.wait(), 2)
    assert not task.done()
    await asyncio.sleep(0)
    release.set()
    result = await task
    assert result["id"] == 1
    assert worker["thread"] != threading.get_ident()


@pytest.mark.anyio
async def test_cancelled_upload_worker_finishes_without_partial_files(monkeypatch, tmp_path):
    loop = asyncio.get_running_loop()
    started = asyncio.Event()
    release = threading.Event()

    class BlockingStream:
        def read(self, _n):
            loop.call_soon_threadsafe(started.set)
            release.wait(5)
            return b""

    cfg = Config(path=Path(tmp_path) / "config.json")
    db = Database(Path(tmp_path) / "test.db")
    try:
        service = TransferService(cfg, db)
        monkeypatch.setattr(main, "transfers", service, raising=False)
        request = SimpleNamespace(headers={})
        filename = f"cancel-{os.getpid()}-{int(time.time() * 1000)}.bin"
        upload = SimpleNamespace(file=BlockingStream(), filename=filename)
        user = {"role": "editor", "status": "active"}

        task = asyncio.create_task(main.transfer_upload(request, upload, user))
        await asyncio.wait_for(started.wait(), 2)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        release.set()
        saved = cfg.inbox_dir / filename
        for _ in range(200):
            if saved.exists():
                break
            await asyncio.sleep(0.01)
        assert saved.exists()
        assert not list(cfg.inbox_dir.glob(".penguinterm-*.part"))
    finally:
        db.close()


def test_public_ip_uses_timeout_and_returns_none_on_timeout(monkeypatch):
    seen = {}

    def fake_urlopen(request, timeout=None):
        seen["timeout"] = timeout
        raise TimeoutError("timed out")

    monkeypatch.setattr(diag.urllib.request, "urlopen", fake_urlopen)
    assert diag.public_ip("https://example.invalid/ip", timeout=2.5) is None
    assert seen["timeout"] == 2.5


def test_firewall_status_handles_subprocess_timeout(monkeypatch):
    def fake_run(cmd, **_kwargs):
        raise subprocess.TimeoutExpired(cmd, 4)

    monkeypatch.setattr(subprocess, "run", fake_run)
    result = diag.firewall_status()
    assert "timed out" in result


@pytest.mark.anyio
async def test_diagnostics_runs_off_event_loop(monkeypatch):
    loop = asyncio.get_running_loop()
    started = asyncio.Event()
    release = threading.Event()
    worker = {}

    def slow_collect(cfg, active_connections=0):
        worker["thread"] = threading.get_ident()
        loop.call_soon_threadsafe(started.set)
        release.wait(5)
        return {"local_ips": [], "notes": []}

    monkeypatch.setattr(main, "collect_diagnostics", slow_collect)
    task = asyncio.create_task(main.diagnostics(user={}))
    await asyncio.wait_for(started.wait(), 2)
    assert not task.done()
    await asyncio.sleep(0)
    release.set()
    assert (await task)["notes"] == []
    assert worker["thread"] != threading.get_ident()


def test_shell_detection_is_cached(monkeypatch):
    calls = []

    def detect():
        calls.append(1)
        return [dict(SAMPLE_SHELL)]

    monkeypatch.setattr(shells, "_detect_posix", detect)
    first = shells.detect_shells()
    second = shells.detect_shells()
    assert len(calls) == 1
    assert first == second
    first[0]["name"] = "MUTATED"
    assert shells.detect_shells()[0]["name"] == "Bash"


def test_shell_detection_retries_after_failure(monkeypatch):
    calls = []

    def flaky():
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("detection failed")
        return [dict(SAMPLE_SHELL)]

    monkeypatch.setattr(shells, "_detect_posix", flaky)
    with pytest.raises(RuntimeError):
        shells.detect_shells()
    assert shells.detect_shells()[0]["id"] == "bash"
    shells.detect_shells()
    assert len(calls) == 2


def test_shell_detection_does_not_cache_empty_results(monkeypatch):
    calls = []

    def empty_then_shell():
        calls.append(1)
        return [] if len(calls) == 1 else [dict(SAMPLE_SHELL)]

    monkeypatch.setattr(shells, "_detect_posix", empty_then_shell)
    assert shells.detect_shells() == []
    assert shells.detect_shells()[0]["id"] == "bash"
    assert len(calls) == 2


def test_shell_cache_expires_and_can_be_invalidated(monkeypatch):
    calls = []
    monkeypatch.setattr(shells, "_detect_posix",
                        lambda: calls.append(1) or [dict(SAMPLE_SHELL)])
    shells.detect_shells()
    shells.detect_shells()
    assert len(calls) == 1
    shells.detect_shells(max_age=0)
    assert len(calls) == 2
    shells.invalidate_shell_cache()
    shells.detect_shells()
    assert len(calls) == 3


def test_session_close_completes_quickly_and_delivers_exit(monkeypatch):
    monkeypatch.setattr(events_bus, "_loop", None)
    tmp = tempfile.mkdtemp()
    db = Database(tmp + "/test.db")
    cfg = Config(path=Path(tmp) / "config.json")
    manager = SessionManager(cfg, db)
    owner = {"id": 1, "username": "owner", "role": "owner", "status": "active"}
    try:
        db.setup_owner("owner", "x", "00" * 16)
        session = manager.create(shell_id=None, title=None, kind="shared", user=owner)
        sub, _ = manager.attach(session, owner)
        started = time.perf_counter()
        assert manager.close(session) is True
        elapsed = time.perf_counter() - started
        assert elapsed < 0.12
        assert session.id not in manager.sessions

        async def drain_until_exit():
            while True:
                item = await sub.queue.get()
                if item is None:
                    return True

        assert asyncio.run(drain_until_exit()) is True
    finally:
        manager.shutdown_all()
        db.close()


def test_server_status_route_is_registered():
    assert any(getattr(route, "path", None) == "/api/server/status"
               for route in main.app.routes)
