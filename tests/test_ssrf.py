"""Regression tests for the M1 SSRF fix (probe and saved-server destinations)."""
import os
import sys
import tempfile
import time
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("PENGUINTERM_DATA_DIR", tempfile.mkdtemp(prefix="penguinterm-test-"))

from backend import main


def _tokens(client):
    status = client.get("/api/auth/status").json()
    if status["setup_required"]:
        r = client.post("/api/auth/setup", json={"username": "owner", "password": "password123"})
    else:
        r = client.post("/api/auth/login", json={"username": "owner", "password": "password123"})
    assert r.status_code == 200, r.text
    owner = r.json()["token"]
    client.post("/api/users", json={"username": "ed", "password": "password123", "role": "editor"},
                headers={"Authorization": f"Bearer {owner}"})
    lr = client.post("/api/auth/login", json={"username": "ed", "password": "password123"})
    assert lr.status_code == 200, lr.text
    return owner, lr.json()["token"]


def _addr(ip):
    return [(2 if ":" not in ip else 10, 1, 6, "", (ip, 0))]


def _fake_transport(captured):
    def factory(hostname, address, port, verify=False):
        captured.append({"hostname": hostname, "address": address, "port": port, "verify": verify})

        def handler(request):
            return httpx.Response(200, json={"service": "PenguinTerm",
                                             "version": "1.0.0", "platform": "linux"})

        return httpx.MockTransport(handler)
    return factory


def _fake_cfg(**values):
    return SimpleNamespace(get=lambda key, default=None: values.get(key, default))


@pytest.mark.anyio
async def test_direct_probe_loopback_never_connects(monkeypatch):
    attempts = []

    class NoConnect:
        def __init__(self, *a, **k):
            attempts.append(1)
            raise AssertionError("connection must not be attempted for a blocked destination")

    monkeypatch.setattr(httpx, "AsyncClient", NoConnect)
    for host in ("127.0.0.1", "169.254.169.254", "0.0.0.0", "::1", "[::1]",
                 "::ffff:127.0.0.1", "::ffff:169.254.169.254"):
        result = await main._probe(host, 8443, False)
        assert result["reachable"] is False
        assert result["latency_ms"] is None
        assert "not allowed" in result["detail"]
    assert attempts == []


def test_validate_rejects_loopback_link_local_unspecified_and_ipv6(monkeypatch):
    for bad in ("127.0.0.1", "127.0.0.2", "localhost", "169.254.169.254",
                "0.0.0.0", "::1", "[::1]", "fe80::1", "::ffff:127.0.0.1",
                "::ffff:169.254.169.254", "::ffff:0.0.0.0", "192.0.2.10"):
        with pytest.raises(ValueError):
            main._validate_probe_host(bad)

    # Hostnames that resolve to loopback (including unusual numeric spellings)
    # are rejected after resolution, not by string comparison.
    monkeypatch.setattr(main.socket, "getaddrinfo",
                        lambda *a, **kw: _addr("127.0.0.1"))
    with pytest.raises(ValueError):
        main._validate_probe_host("2130706433")
    with pytest.raises(ValueError):
        main._validate_probe_host("loopback.example")


def test_ipv4_mapped_ipv6_cannot_bypass_validation():
    with pytest.raises(ValueError):
        main._validate_probe_host("::ffff:127.0.0.1", allow_private=False)
    with pytest.raises(ValueError):
        main._validate_probe_host("::ffff:10.0.0.5", allow_private=False)
    # A private IPv4-mapped address is only reachable through the explicit opt-in.
    assert main._validate_probe_host("::ffff:10.0.0.5", allow_private=True) == (
        "[::ffff:10.0.0.5]", None, None)
    assert main._validate_probe_host("::ffff:93.184.216.34", allow_private=False) == (
        "[::ffff:93.184.216.34]", None, None)


def test_dns_resolving_to_prohibited_address_is_rejected(monkeypatch):
    monkeypatch.setattr(main.socket, "getaddrinfo", lambda *a, **kw: _addr("10.0.0.7"))
    with pytest.raises(ValueError):
        main._validate_probe_host("internal.example", allow_private=False)
    monkeypatch.setattr(main.socket, "getaddrinfo", lambda *a, **kw: _addr("127.0.0.1"))
    with pytest.raises(ValueError):
        main._validate_probe_host("internal.example", allow_private=True)


def test_dns_mixed_public_and_prohibited_addresses_is_rejected(monkeypatch):
    mixed = _addr("93.184.216.34") + _addr("169.254.169.254")
    monkeypatch.setattr(main.socket, "getaddrinfo", lambda *a, **kw: mixed)
    with pytest.raises(ValueError):
        main._validate_probe_host("mixed.example", allow_private=False)
    with pytest.raises(ValueError):
        main._validate_probe_host("mixed.example", allow_private=True)

    public_and_private = _addr("93.184.216.34") + _addr("10.0.0.7")
    monkeypatch.setattr(main.socket, "getaddrinfo", lambda *a, **kw: public_and_private)
    with pytest.raises(ValueError):
        main._validate_probe_host("mixed2.example", allow_private=False)
    assert main._validate_probe_host("mixed2.example", allow_private=True)[0] == "mixed2.example"


@pytest.mark.anyio
async def test_dns_rebinding_cannot_redirect_connection(monkeypatch):
    answers = [_addr("93.184.216.34"), _addr("127.0.0.1")]
    lookups = []

    def rebinding_getaddrinfo(*a, **kw):
        lookups.append(1)
        return answers[0] if len(lookups) == 1 else answers[1]

    monkeypatch.setattr(main.socket, "getaddrinfo", rebinding_getaddrinfo)
    captured = []
    monkeypatch.setattr(main, "PinnedHttpxTransport", _fake_transport(captured))
    monkeypatch.setattr(main, "cfg", _fake_cfg(probe_tls_verify=False,
                                               allow_private_server_hosts=False))

    result = await main._probe("rebind.example", 443, True)
    assert result["reachable"] is True
    assert captured == [{"hostname": "rebind.example", "address": "93.184.216.34",
                         "port": 443, "verify": False}]
    assert len(lookups) == 1  # only the validator performed DNS


@pytest.mark.anyio
async def test_loopback_first_resolution_is_not_retried(monkeypatch):
    answers = [_addr("127.0.0.1"), _addr("93.184.216.34")]
    lookups = []

    def rebinding_getaddrinfo(*a, **kw):
        lookups.append(1)
        return answers[0] if len(lookups) == 1 else answers[1]

    monkeypatch.setattr(main.socket, "getaddrinfo", rebinding_getaddrinfo)
    captured = []
    monkeypatch.setattr(main, "PinnedHttpxTransport", _fake_transport(captured))
    monkeypatch.setattr(main, "cfg", _fake_cfg(probe_tls_verify=False,
                                               allow_private_server_hosts=False))
    result = await main._probe("rebind2.example", 443, True)
    assert result["reachable"] is False
    assert captured == []
    assert len(lookups) == 1


@pytest.mark.anyio
async def test_public_destination_still_probes(monkeypatch):
    monkeypatch.setattr(main.socket, "getaddrinfo", lambda *a, **kw: _addr("93.184.216.34"))
    captured = []
    monkeypatch.setattr(main, "PinnedHttpxTransport", _fake_transport(captured))
    monkeypatch.setattr(main, "cfg", _fake_cfg(probe_tls_verify=True,
                                               allow_private_server_hosts=False))
    result = await main._probe("public.example", 443, True)
    assert result["reachable"] is True
    assert result["service"] == "PenguinTerm"
    assert captured[0]["address"] == "93.184.216.34"
    assert captured[0]["verify"] is True


def test_saved_server_test_applies_same_policy_for_editors():
    with TestClient(main.app) as client:
        _owner, editor_token = _tokens(client)
        headers = {"Authorization": f"Bearer {editor_token}"}
        for host in ("127.0.0.1", "169.254.169.254", "0.0.0.0", "::1",
                     "[::1]", "::ffff:127.0.0.1"):
            direct = client.post("/api/servers/probe",
                                 json={"host": host, "port": 8080}, headers=headers)
            assert direct.status_code == 422, (host, direct.text)
            save = client.post("/api/servers",
                               json={"label": "x", "host": host, "port": 8080},
                               headers=headers)
            assert save.status_code == 422, (host, save.text)

        # A legacy row saved before validation existed must not become an exemption.
        cur = main.db.execute(
            "INSERT INTO saved_servers(label, host, port, tls, username, added_at, last_status)"
            " VALUES (?,?,?,?,?,?,?)",
            ("legacy", "127.0.0.1", 8080, 1, "", time.time(), "unknown"))
        server_id = cur.lastrowid

        attempts = []

        class NoConnect:
            def __init__(self, *a, **k):
                attempts.append(1)
                raise AssertionError("connection must not be attempted")

        import httpx as _httpx
        original = _httpx.AsyncClient
        _httpx.AsyncClient = NoConnect
        try:
            tested = client.post(f"/api/servers/{server_id}/test", headers=headers)
        finally:
            _httpx.AsyncClient = original
        assert tested.status_code == 200
        payload = tested.json()
        assert payload["reachable"] is False
        assert "not allowed" in payload["detail"]
        assert attempts == []


def test_private_network_hosts_require_owner_opt_in_and_stay_narrow(monkeypatch):
    with pytest.raises(ValueError):
        main._validate_probe_host("192.168.1.20")
    for allowed in ("10.0.0.5", "172.16.5.4", "192.168.1.20", "100.64.0.5",
                    "fc00::1", "::ffff:192.168.1.5"):
        assert main._validate_probe_host(allowed, allow_private=True)
    for always_blocked in ("127.0.0.1", "169.254.169.254", "0.0.0.0", "::1",
                           "fe80::1", "192.0.2.10", "224.0.0.1"):
        with pytest.raises(ValueError):
            main._validate_probe_host(always_blocked, allow_private=True)
    main.validate_setting("allow_private_server_hosts", True)
