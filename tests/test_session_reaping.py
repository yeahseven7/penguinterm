"""Session reaping, limit eviction and geometry clamping tests."""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from backend.config import Config
from backend.db import Database
from backend.terminal import SessionManager
from backend.shells import detect_shells, default_shell

OWNER = {"id": 1, "username": "testowner", "role": "owner", "status": "active"}


@pytest.fixture()
def manager(tmp_path):
    cfg = Config(tmp_path / "config.json")
    db = Database(tmp_path / "test.db")
    mgr = SessionManager(cfg, db)
    yield mgr
    mgr.shutdown_all()
    db.close()


def _shell_id():
    shell_id = default_shell(detect_shells())
    if shell_id is None:
        pytest.skip("no shell detected on this platform")
    return shell_id


def test_exited_session_removed_after_subscribers_detach(manager):
    session = manager.create(shell_id=_shell_id(), title="reap", kind="local", user=OWNER)
    first, _ = manager.attach(session, OWNER)
    second, _ = manager.attach(session, OWNER)
    session.exited = True
    manager.detach(session, first)
    assert session.id in manager.sessions
    manager.detach(session, second)
    assert session.id not in manager.sessions


def test_session_limit_evicts_exited_sessions_first(manager):
    shell_id = _shell_id()
    manager.cfg.set("max_sessions", 2)
    first = manager.create(shell_id=shell_id, title="1", kind="local", user=OWNER)
    active = manager.create(shell_id=shell_id, title="2", kind="local", user=OWNER)
    first.exited = True
    manager.cfg.set("max_sessions", 1)
    with pytest.raises(RuntimeError):
        manager.create(shell_id=shell_id, title="3", kind="local", user=OWNER)
    assert first.id not in manager.sessions
    assert active.id in manager.sessions
    manager.close(active, OWNER)


def test_idle_session_reaped(manager):
    session = manager.create(shell_id=_shell_id(), title="idle", kind="local", user=OWNER)
    manager.cfg.set("session_idle_minutes", 1)
    session.last_activity = time.time() - 120
    manager._reap_idle()
    assert session.id not in manager.sessions


def test_create_clamps_cols_rows(manager):
    shell_id = _shell_id()
    large = manager.create(shell_id=shell_id, title="large", kind="local", user=OWNER,
                           cols=70000, rows=9999)
    assert large.cols == 300
    assert large.rows == 120
    time.sleep(0.2)
    assert not large.exited
    manager.close(large, OWNER)

    small = manager.create(shell_id=shell_id, title="small", kind="local", user=OWNER,
                           cols=1, rows=1)
    assert small.cols == 20
    assert small.rows == 5
    manager.close(small, OWNER)
