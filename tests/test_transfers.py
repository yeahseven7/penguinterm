"""Unit tests for file transfer storage and deletion eligibility."""
import hashlib
import io
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from backend.config import Config
from backend.db import Database
from backend.file_transfer.service import (
    TransferService,
    is_stored_transfer_path,
    transfer_payload_path,
)


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("PENGUINTERM_DATA_DIR", str(tmp_path / "data"))
    cfg = Config(path=tmp_path / "config.json")
    db = Database(tmp_path / "test.db")
    yield cfg, db, TransferService(cfg, db)
    db.close()


def test_stored_transfer_path_only_allows_inbox_and_outbox(env, tmp_path):
    cfg, db, _ = env
    inbox_file = cfg.inbox_dir / "received.bin"
    inbox_file.write_bytes(b"data")
    outbox_file = cfg.outbox_dir / "staged.bin"
    outbox_file.write_bytes(b"data")
    shared_dir = tmp_path / "shared"
    shared_dir.mkdir()
    shared_file = shared_dir / "original.bin"
    shared_file.write_bytes(b"data")
    db.add_shared_dir(str(shared_dir))

    assert is_stored_transfer_path(cfg, inbox_file) is True
    assert is_stored_transfer_path(cfg, outbox_file) is True
    assert is_stored_transfer_path(cfg, shared_file) is False


def test_delete_payload_eligibility_respects_direction(env, tmp_path):
    cfg, _, _ = env
    inbox_file = cfg.inbox_dir / "received.bin"
    inbox_file.write_bytes(b"data")
    shared_dir = tmp_path / "shared"
    shared_dir.mkdir()
    shared_file = shared_dir / "original.bin"
    shared_file.write_bytes(b"data")

    receive_row = {"direction": "receive", "path": str(inbox_file)}
    send_row = {"direction": "send", "path": str(shared_file)}
    shared_receive_row = {"direction": "receive", "path": str(shared_file)}

    assert transfer_payload_path(cfg, receive_row) == inbox_file.resolve()
    assert transfer_payload_path(cfg, send_row) is None
    assert transfer_payload_path(cfg, shared_receive_row) is None


def test_save_stream_rejects_sha256_mismatch(env):
    cfg, db, svc = env
    with pytest.raises(ValueError):
        svc.save_stream(io.BytesIO(b"hello"), "bad.bin", expected_sha256="0" * 64)
    assert list(cfg.inbox_dir.iterdir()) == []
    assert db.list_transfers() == []


def test_save_stream_records_transfer(env):
    cfg, db, svc = env
    payload = b"hello transfer"
    digest = hashlib.sha256(payload).hexdigest()
    result = svc.save_stream(io.BytesIO(payload), "good.bin", peer="peer1",
                             expected_sha256=digest)

    assert result["sha256"] == digest
    assert result["filename"] == "good.bin"
    stored = cfg.inbox_dir / result["filename"]
    assert stored.read_bytes() == payload
    rows = db.list_transfers()
    assert len(rows) == 1
    assert rows[0]["id"] == result["id"]
    assert rows[0]["filename"] == "good.bin"
    assert rows[0]["sha256"] == digest
    assert rows[0]["direction"] == "receive"


def test_save_stream_retries_on_link_collision(env, monkeypatch):
    cfg, db, svc = env
    real_link = os.link
    collided = []

    def racing_link(src, dst):
        if not collided:
            collided.append(dst)
            open(dst, "wb").close()
            raise FileExistsError(dst)
        return real_link(src, dst)

    monkeypatch.setattr("backend.file_transfer.service.os.link", racing_link)
    payload = b"race"
    result = svc.save_stream(io.BytesIO(payload), "same.bin")

    assert result["filename"] == "same (1).bin"
    assert (cfg.inbox_dir / "same.bin").read_bytes() == b""
    assert (cfg.inbox_dir / "same (1).bin").read_bytes() == payload
    assert db.list_transfers()[0]["filename"] == "same (1).bin"
