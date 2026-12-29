"""Terminal session registry: local (private) and shared sessions.

Responsibilities:
  * spawn real shell processes (ConPTY / PTY) with the right cwd, env, limits
  * fan output out to every attached viewer with a scrollback replay buffer
  * gate input by role + session input mode
  * reap dead sessions and enforce limits

Threading model: one daemon thread per session pumps bytes from the OS-level
reader queue into the scrollback ring and into each subscriber's asyncio
queue (delivery is marshalled onto the bound asyncio loop). Websocket
handlers consume those queues. No event loop is required at spawn time.
"""
from __future__ import annotations

import asyncio
import os
import sys
import time
import uuid
import threading
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..config import Config
from ..db import Database
from ..events import events_bus
from .. import security
from ..shells import ShellInfo, detect_shells
from .base import TerminalProcess

if sys.platform == "win32":
    from .windows import WindowsConPty as _PlatformTerminal
else:
    from .linux import LinuxPty as _PlatformTerminal


class SubscriberQueue:
    """Per-viewer output buffer bounded by item count and total bytes.

    A slow viewer loses the oldest output instead of letting the queue grow
    without bound. Process exit is tracked separately from the data so the
    exit sentinel is delivered even when the buffer was full.
    """

    def __init__(self, max_items: int = 2000, max_bytes: int = 2_000_000) -> None:
        self._items: deque[bytes] = deque()
        self._bytes = 0
        self._max_items = max_items
        self._max_bytes = max_bytes
        self._exited = False
        self._waiter: asyncio.Future[bytes | None] | None = None

    def qsize(self) -> int:
        return len(self._items)

    def empty(self) -> bool:
        return not self._items

    @property
    def queued_bytes(self) -> int:
        return self._bytes

    def put_nowait(self, item: bytes | None) -> None:
        if item is None:
            self._exited = True
            self._wake()
            return
        if len(item) > self._max_bytes:
            item = item[-self._max_bytes:]
        self._items.append(item)
        self._bytes += len(item)
        while self._items and (len(self._items) > self._max_items
                               or self._bytes > self._max_bytes):
            dropped = self._items.popleft()
            self._bytes -= len(dropped)
        self._wake()

    async def get(self) -> bytes | None:
        if self._items:
            return self._pop()
        if self._exited:
            return None
        waiter: asyncio.Future[bytes | None] = asyncio.get_running_loop().create_future()
        self._waiter = waiter
        try:
            return await waiter
        finally:
            if self._waiter is waiter:
                self._waiter = None

    def _pop(self) -> bytes:
        item = self._items.popleft()
        self._bytes -= len(item)
        return item

    def _wake(self) -> None:
        waiter = self._waiter
        if waiter is None or waiter.done():
            return
        if self._items:
            waiter.set_result(self._pop())
        elif self._exited:
            waiter.set_result(None)


@dataclass
class Subscriber:
    user_id: int
    username: str
    role: str
    queue: SubscriberQueue = field(default_factory=SubscriberQueue)
    ctrl_queue: asyncio.Queue = field(default_factory=lambda: asyncio.Queue(maxsize=200))
    _key: str | None = None


@dataclass
class Session:
    id: str
    title: str
    shell_id: str
    shell_name: str
    shell_kind: str
    shell_path: str
    kind: str                  # 'local' | 'shared'
    created_by: int
    created_by_name: str
    restricted: bool
    input_mode: str            # 'all' | 'owner'  (shared sessions)
    created_at: float
    cols: int
    rows: int
    process: TerminalProcess
    scrollback: bytearray = field(default_factory=bytearray)
    total_output_bytes: int = 0
    subscribers: dict[str, Subscriber] = field(default_factory=dict)
    exited: bool = False
    exit_code: int | None = None
    ended_at: float | None = None
    last_activity: float = field(default_factory=time.time)
    write_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    _scrollback_lock: threading.Lock = field(default_factory=threading.Lock)
    _job_handle: Any = None


def _shell_by_id(shell_id: str) -> ShellInfo | None:
    for shell in detect_shells():
        if shell["id"] == shell_id:
            return shell
    return None


class SessionManager:
    def __init__(self, cfg: Config, db: Database):
        self.cfg = cfg
        self.db = db
        self.sessions: dict[str, Session] = {}
        self._max_buffer = int(cfg.get("max_output_buffer", 2_000_000))
        self._reaper_stop = threading.Event()
        security.ensure_shims(cfg.shim_dir)
        threading.Thread(target=self._reaper_loop, name="session-reaper", daemon=True).start()

    # ------------------------------------------------------------------
    # creation
    # ------------------------------------------------------------------
    def create(self, *, shell_id: str | None, title: str | None,
               kind: str, user: dict[str, Any],
               input_mode: str = "all", cols: int = 120, rows: int = 30,
               restricted: bool | None = None) -> Session:
        if kind not in ("local", "shared"):
            raise ValueError("Session kind must be 'local' or 'shared'")
        if kind == "shared" and user["role"] != "owner":
            raise PermissionError("Only the server owner can open a shared session")
        if kind == "local" and user["role"] != "owner":
            allow = bool(self.cfg.get("remote_create_sessions", False))
            if not (allow and user["role"] == "editor"):
                raise PermissionError("Remote users may not open local sessions on this host")

        cols = max(20, min(int(cols), 300))
        rows = max(5, min(int(rows), 120))

        active = [s for s in self.sessions.values() if not s.exited]
        if len(active) >= int(self.cfg.get("max_sessions", 16)):
            self._evict_exited()
            active = [s for s in self.sessions.values() if not s.exited]
        if len(active) >= int(self.cfg.get("max_sessions", 16)):
            raise RuntimeError("Session limit reached")

        shell = _shell_by_id(shell_id) if shell_id else None
        if shell is None:
            shells = detect_shells()
            from ..shells import default_shell
            fallback = default_shell(shells)
            shell = next((s for s in shells if s["id"] == fallback), None)
        if shell is None:
            raise RuntimeError("No shell detected on this system")

        is_remote = int(user["id"]) != self._owner_user_id()
        if restricted is None:
            restricted = bool(self.cfg.get("restricted_mode", True)) and (
                is_remote
                or user["role"] != "owner"
                or not bool(self.cfg.get("allow_owner_full_shell", True))
            )

        env = self._build_env(restricted=restricted)
        cwd = self._start_cwd(restricted)
        argv = [shell["path"], *shell["args"]]

        if sys.platform == "win32":
            proc = _PlatformTerminal(argv, cwd=cwd, env=env,
                                      rows=rows, cols=cols)
        else:
            proc = _PlatformTerminal(argv, cwd=cwd, env=env,
                                      rows=rows, cols=cols,
                                      preexec_limits=(
                                          security.apply_linux_limits if restricted else None))

        session_id = uuid.uuid4().hex[:12]
        session = Session(
            id=session_id,
            title=title or shell["name"],
            shell_id=shell["id"],
            shell_name=shell["name"],
            shell_kind=shell["kind"],
            shell_path=shell["path"],
            kind=kind,
            created_by=int(user["id"]),
            created_by_name=user["username"],
            restricted=restricted,
            input_mode=input_mode if input_mode in ("all", "owner") else "all",
            created_at=time.time(),
            cols=cols, rows=rows,
            process=proc,
        )
        if sys.platform == "win32" and restricted and proc.pid:
            session._job_handle = security.apply_windows_job_object(proc.pid)

        self.sessions[session_id] = session
        self._spawn_pump(session)

        self.db.log("INFO", f"session {session_id} created ({kind}, shell={shell['id']}, "
                            f"restricted={restricted}, by {user['username']})", "terminal")
        if session.kind == "shared":
            events_bus.publish("session_created", {"id": session.id, "kind": "shared"})
        return session

    def _evict_exited(self) -> None:
        for session in list(self.sessions.values()):
            if session.exited and not session.subscribers:
                self._finalize_exited(session)

    def _reap_idle(self) -> None:
        minutes = float(self.cfg.get("session_idle_minutes", 0) or 0)
        if minutes <= 0:
            return
        cutoff = time.time() - minutes * 60
        for session in list(self.sessions.values()):
            if session.subscribers:
                continue
            if session.last_activity < cutoff:
                try:
                    self.close(session)
                except Exception:
                    pass

    def _reaper_loop(self) -> None:
        while not self._reaper_stop.wait(30):
            try:
                self._reap_idle()
            except Exception:
                pass

    def _owner_user_id(self) -> int:
        row = self.db.query_one("SELECT id FROM users WHERE role='owner' ORDER BY id LIMIT 1")
        return int(row["id"]) if row else -1

    def _build_env(self, *, restricted: bool) -> dict[str, str]:
        if restricted:
            env = security.scrub_env(extra_path=str(self.cfg.shim_dir), restricted=True)
        else:
            env = dict(os.environ)
            env["PENGUINTERM_RESTRICTED"] = "0"
        env["TERM"] = "xterm-256color"
        env["COLORTERM"] = "truecolor"
        env.setdefault("LANG", "C.UTF-8")
        return env

    def _start_cwd(self, restricted: bool) -> str:
        if restricted:
            return security.remote_start_cwd(self.cfg.get)
        return str(Path.home())

    # ------------------------------------------------------------------
    # output pumping (one daemon thread per session)
    # ------------------------------------------------------------------
    def _spawn_pump(self, session: Session) -> None:
        src = session.process.output_queue

        def pump() -> None:
            while True:
                try:
                    item = src.get()
                except Exception:
                    item = None
                if item is None:
                    self._handle_exit(session)
                    return
                with session._scrollback_lock:
                    session.scrollback.extend(item)
                    overflow = len(session.scrollback) - self._max_buffer
                    if overflow > 0:
                        del session.scrollback[:overflow]
                    session.total_output_bytes += len(item)
                    session.last_activity = time.time()
                    for key, sub in list(session.subscribers.items()):
                        self._offer(session, key, sub, item)

        threading.Thread(target=pump, name=f"pump-{session.id}", daemon=True).start()

    def _offer(self, session: Session, key: str, sub: Subscriber,
               item: bytes | None) -> None:
        loop = events_bus.loop  # bound at app startup
        if loop is not None:
            try:
                loop.call_soon_threadsafe(self._deliver, session, key, sub, item)
                return
            except RuntimeError:
                pass
        # No loop (tests): direct best-effort put
        self._deliver(session, key, sub, item)

    def _deliver(self, session: Session, key: str, sub: Subscriber,
                 item: bytes | None) -> None:
        sub.queue.put_nowait(item)

    def _handle_exit(self, session: Session) -> None:
        if session.exited:
            return
        session.exited = True
        session.ended_at = time.time()
        self.db.log("INFO", f"session {session.id} exited", "terminal")
        if session.kind == "shared":
            events_bus.publish("session_exited", {"id": session.id, "kind": "shared"})
        for key, sub in list(session.subscribers.items()):
            self._offer(session, key, sub, None)

    # ------------------------------------------------------------------
    # attach / detach / IO
    # ------------------------------------------------------------------
    def can_view(self, session: Session, user: dict[str, Any]) -> bool:
        if session.kind == "local":
            return int(user["id"]) == session.created_by
        return user.get("status") == "active"

    def can_input(self, session: Session, user: dict[str, Any]) -> bool:
        if session.exited:
            return False
        if session.kind == "local":
            return int(user["id"]) == session.created_by
        if user["role"] == "owner":
            return True
        if user["role"] != "editor":
            return False  # viewers never type
        return session.input_mode == "all"

    def attach(self, session: Session, user: dict[str, Any],
               max_bytes: int | None = None) -> tuple[Subscriber, bytes]:
        if not self.can_view(session, user):
            raise PermissionError("Not allowed to view this session")
        sub = Subscriber(user_id=int(user["id"]), username=user["username"], role=user["role"])
        sub_id = uuid.uuid4().hex
        sub._key = sub_id
        with session._scrollback_lock:
            session.subscribers[sub_id] = sub
            replay = bytes(session.scrollback)
        if max_bytes:
            replay = replay[-max_bytes:]
        return sub, replay

    def detach(self, session: Session, sub: Subscriber) -> None:
        if sub._key is not None:
            session.subscribers.pop(sub._key, None)
        if session.exited and not session.subscribers:
            self._finalize_exited(session)

    def broadcast_viewers(self, session: Session) -> None:
        viewers = [{"username": s.username, "role": s.role}
                   for s in session.subscribers.values()]
        payload = {"type": "viewers", "session_id": session.id, "viewers": viewers}
        for sub in list(session.subscribers.values()):
            try:
                sub.ctrl_queue.put_nowait(payload)
            except asyncio.QueueFull:
                pass

    def send_ctrl(self, session: Session, sub: Subscriber, payload: dict[str, Any]) -> None:
        try:
            sub.ctrl_queue.put_nowait(payload)
        except asyncio.QueueFull:
            pass

    async def write(self, session: Session, user: dict[str, Any], data: bytes) -> bool:
        if not self.can_input(session, user):
            return False
        # Defense-in-depth: log risky command lines (not a boundary).
        try:
            risk = security.classify_command(data.decode("utf-8", errors="ignore"))
            if risk:
                self.db.log("WARN", f"risky input in session {session.id} from "
                                    f"{user['username']}: pattern {risk}", "security")
        except Exception:
            pass
        async with session.write_lock:
            session.process.write(data)
        return True

    def resize(self, session: Session, user: dict[str, Any], cols: int, rows: int) -> None:
        if not self.can_view(session, user) or not self.can_input(session, user):
            raise PermissionError("Not allowed to resize this session")
        cols = max(20, min(int(cols), 300))
        rows = max(5, min(int(rows), 120))
        session.cols, session.rows = cols, rows
        session.process.resize(rows, cols)

    def _finalize_exited(self, session: Session) -> None:
        """Drop an already-exited session's bookkeeping without terminating."""
        self.sessions.pop(session.id, None)
        for key, sub in list(session.subscribers.items()):
            self._offer(session, key, sub, None)
        if session.kind == "shared":
            events_bus.publish("session_closed", {"id": session.id, "kind": "shared"})

    def close(self, session: Session, user: dict[str, Any] | None = None) -> bool:
        if user is not None and int(user["id"]) != session.created_by and user["role"] != "owner":
            return False
        try:
            session.process.terminate()
        except Exception:
            pass
        self._finalize_exited(session)
        return True

    # ------------------------------------------------------------------
    # introspection
    # ------------------------------------------------------------------
    def describe(self, session: Session, for_user: dict[str, Any] | None) -> dict[str, Any]:
        viewers = [{"username": s.username, "role": s.role}
                   for s in session.subscribers.values()]
        return {
            "id": session.id,
            "title": session.title,
            "shell_id": session.shell_id,
            "shell_name": session.shell_name,
            "shell_kind": session.shell_kind,
            "kind": session.kind,
            "created_by": session.created_by_name,
            "restricted": session.restricted,
            "input_mode": session.input_mode,
            "created_at": session.created_at,
            "cols": session.cols,
            "rows": session.rows,
            "exited": session.exited,
            "viewer_count": len(viewers),
            "viewers": viewers,
            "host_os": sys.platform,
            "can_input": (self.can_input(session, for_user) if for_user else False),
        }

    def list_for(self, user: dict[str, Any]) -> list[dict[str, Any]]:
        return [self.describe(s, user) for s in self.sessions.values()
                if self.can_view(s, user)]

    def get(self, session_id: str) -> Session | None:
        return self.sessions.get(session_id)

    def shutdown_all(self) -> None:
        self._reaper_stop.set()
        for session in list(self.sessions.values()):
            try:
                session.process.terminate()
            except Exception:
                pass
        self.sessions.clear()
