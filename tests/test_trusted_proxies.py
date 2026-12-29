"""Regression tests for M2: trusted reverse-proxy client IP handling."""
import ipaddress
import json
import os
import sys
import tempfile
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from starlette.datastructures import Headers

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("PENGUINTERM_DATA_DIR", tempfile.mkdtemp(prefix="penguinterm-test-"))

from backend import main
from backend.config import Config, parse_trusted_proxies
from backend.main import resolve_client_ip


class FakeRequest:
    def __init__(self, host, xff=None, extra_headers=()):
        self.client = SimpleNamespace(host=host)
        raw = []
        if xff is not None:
            values = xff if isinstance(xff, (list, tuple)) else [xff]
            raw.extend((b"x-forwarded-for", str(value).encode("latin-1")) for value in values)
        raw.extend((key.lower().encode("latin-1"), value.encode("latin-1"))
                   for key, value in extra_headers)
        self.headers = Headers(raw=raw)


def test_no_trusted_proxies_ignores_forwarded_headers():
    request = FakeRequest("203.0.113.9", xff="198.51.100.5")
    assert resolve_client_ip(request, []) == "203.0.113.9"
    assert resolve_client_ip(request) == "203.0.113.9"


def test_untrusted_direct_peer_cannot_change_effective_ip():
    request = FakeRequest("203.0.113.9", xff="198.51.100.5, 127.0.0.1")
    assert resolve_client_ip(request, ["127.0.0.1"]) == "203.0.113.9"


def test_untrusted_peer_cannot_spoof_trusted_chain():
    request = FakeRequest("203.0.113.9", xff="10.0.0.4, 127.0.0.1")
    assert resolve_client_ip(request, ["10.0.0.0/8", "127.0.0.1"]) == "203.0.113.9"


def test_trusted_proxy_with_single_forwarded_client():
    request = FakeRequest("127.0.0.1", xff="198.51.100.20")
    assert resolve_client_ip(request, ["127.0.0.1"]) == "198.51.100.20"


def test_multiple_trusted_proxies_in_chain():
    request = FakeRequest("10.0.0.5", xff="203.0.113.7, 10.0.0.4, 10.0.0.3")
    assert resolve_client_ip(request, ["10.0.0.0/8"]) == "203.0.113.7"


def test_chain_walks_right_to_left_and_stops_at_untrusted_hop():
    request = FakeRequest("10.0.0.5", xff="203.0.113.9, 198.51.100.8, 10.0.0.4")
    assert resolve_client_ip(request, ["10.0.0.0/8"]) == "198.51.100.8"

    # An attacker-prepended value to the left of the untrusted hop is ignored.
    spoofed = FakeRequest("10.0.0.5", xff="192.0.2.55, 203.0.113.9, 198.51.100.8, 10.0.0.4")
    assert resolve_client_ip(spoofed, ["10.0.0.0/8"]) == "198.51.100.8"


def test_malformed_left_prefix_is_ignored_after_client_found():
    request = FakeRequest("127.0.0.2", xff="garbage-token, 198.51.100.20, 10.0.0.4")
    assert resolve_client_ip(request, ["127.0.0.0/8", "10.0.0.0/8"]) == "198.51.100.20"


def test_attacker_prepended_spoofed_ip_is_ignored():
    request = FakeRequest("10.0.0.5", xff="203.0.113.99, 198.51.100.8, 10.0.0.4")
    assert resolve_client_ip(request, ["10.0.0.0/8"]) == "198.51.100.8"


def test_malformed_token_before_untrusted_falls_back_to_direct_peer():
    request = FakeRequest("10.0.0.5", xff="198.51.100.8, bogus, 10.0.0.4")
    assert resolve_client_ip(request, ["10.0.0.0/8"]) == "10.0.0.5"


def test_all_trusted_chain_falls_back_to_direct_peer():
    request = FakeRequest("10.0.0.5", xff="10.0.0.4, 10.0.0.3")
    assert resolve_client_ip(request, ["10.0.0.0/8"]) == "10.0.0.5"

    v6 = FakeRequest("fd00::5", xff="fd00::4, fd00::3")
    assert resolve_client_ip(v6, ["fd00::/8"]) == "fd00::5"


def test_ipv4_and_ipv6_and_ipv4_mapped_normalization():
    v6 = FakeRequest("fd00::5", xff="2001:0DB8:0:0::1")
    assert resolve_client_ip(v6, ["fd00::/8"]) == "2001:db8::1"

    mapped_direct = FakeRequest("::ffff:127.0.0.1", xff="198.51.100.4")
    assert resolve_client_ip(mapped_direct, ["127.0.0.1"]) == "198.51.100.4"

    mapped_hop = FakeRequest("10.0.0.2", xff="::ffff:198.51.100.44")
    assert resolve_client_ip(mapped_hop, ["10.0.0.0/8"]) == "198.51.100.44"

    mapped_config = FakeRequest("127.0.0.1", xff="198.51.100.5")
    assert resolve_client_ip(mapped_config, ["::ffff:127.0.0.1"]) == "198.51.100.5"


def test_malformed_forwarded_headers_fall_back_to_direct_peer():
    for xff in ("not-an-ip", "198.51.100.4, bogus", "198.51.100.4, ",
                "198.51.100.4:8080", "[]", "127.0.0.1; 198.51.100.4"):
        request = FakeRequest("127.0.0.1", xff=xff)
        assert resolve_client_ip(request, ["127.0.0.1"]) == "127.0.0.1", xff


def test_x_real_ip_is_not_trusted():
    request = FakeRequest("127.0.0.1", extra_headers=[("X-Real-IP", "198.51.100.4")])
    assert resolve_client_ip(request, ["127.0.0.1"]) == "127.0.0.1"


def test_multiple_forwarded_for_header_lines_are_joined():
    request = FakeRequest("127.0.0.1", xff=["198.51.100.9, 10.0.0.4", "10.0.0.3"])
    assert resolve_client_ip(request, ["127.0.0.1", "10.0.0.0/8"]) == "198.51.100.9"


def test_parse_trusted_proxies_valid():
    networks = parse_trusted_proxies(["127.0.0.1", "10.0.0.0/8", "2001:db8::/32",
                                      "::ffff:192.0.2.5"])
    assert networks[0] == ipaddress.ip_network("127.0.0.1/32")
    assert networks[1] == ipaddress.ip_network("10.0.0.0/8")
    assert networks[2] == ipaddress.ip_network("2001:db8::/32")
    assert networks[3] == ipaddress.ip_network("192.0.2.5/32")


@pytest.mark.parametrize("bad", ["127.0.0.1", ["not-an-ip"], ["10.0.0.0/33"],
                                 [123], [""], [None], 42, None])
def test_parse_trusted_proxies_invalid(bad):
    with pytest.raises(ValueError):
        parse_trusted_proxies(bad)


def test_config_load_validates_trusted_proxies(tmp_path):
    empty = Config(path=tmp_path / "empty.json")
    assert empty.get("trusted_proxies") == []

    valid_path = tmp_path / "valid.json"
    valid_path.write_text(json.dumps({"trusted_proxies": ["127.0.0.1", "::1", "10.0.0.0/8"]}),
                          encoding="utf-8")
    valid = Config(path=valid_path)
    assert valid.get("trusted_proxies") == ["127.0.0.1", "::1", "10.0.0.0/8"]

    for bad_value in (["not-an-ip"], "127.0.0.1", ["10.0.0.0/33"], [42]):
        bad_path = tmp_path / "bad.json"
        bad_path.write_text(json.dumps({"trusted_proxies": bad_value}), encoding="utf-8")
        with pytest.raises(ValueError) as exc:
            Config(path=bad_path)
        assert "trusted_proxies" in str(exc.value)


def _login(client, username, xff=None):
    headers = {"X-Forwarded-For": xff} if xff is not None else {}
    return client.post("/api/auth/login",
                       json={"username": username, "password": "wrong-password"},
                       headers=headers)


def test_login_rate_limit_uses_resolved_client_ip(monkeypatch):
    monkeypatch.setitem(main.cfg._values, "trusted_proxies", ["127.0.0.1"])
    monkeypatch.setattr(main._ip_login_limiter, "limit", 2)
    with TestClient(main.app, client=("127.0.0.1", 50000)) as client:
        assert _login(client, "spray-a-1", "203.0.113.10").status_code == 401
        assert _login(client, "spray-a-2", "203.0.113.10").status_code == 401
        blocked = _login(client, "spray-a-3", "203.0.113.10")
        assert blocked.status_code == 429
        assert "Retry-After" in blocked.headers

        # A different forwarded client behind the same trusted proxy has its
        # own bucket.
        assert _login(client, "spray-b-1", "203.0.113.11").status_code == 401
        assert _login(client, "spray-b-2", "203.0.113.11").status_code == 401
        assert _login(client, "spray-b-3", "203.0.113.11").status_code == 429


def test_shared_effective_ip_shares_bucket_across_proxy_peers(monkeypatch):
    monkeypatch.setitem(main.cfg._values, "trusted_proxies", ["127.0.0.0/8"])
    monkeypatch.setattr(main._ip_login_limiter, "limit", 2)
    with TestClient(main.app, client=("127.0.0.1", 50001)) as client_a:
        assert _login(client_a, "shared-1", "198.51.100.7").status_code == 401
        assert _login(client_a, "shared-2", "198.51.100.7").status_code == 401
    with TestClient(main.app, client=("127.0.0.2", 50002)) as client_b:
        assert _login(client_b, "shared-3", "198.51.100.7").status_code == 429


def test_untrusted_peer_spoofing_forwarded_for_cannot_escape_own_bucket(monkeypatch):
    monkeypatch.setitem(main.cfg._values, "trusted_proxies", [])
    monkeypatch.setattr(main._ip_login_limiter, "limit", 2)
    with TestClient(main.app, client=("203.0.113.50", 50000)) as client:
        assert _login(client, "spoof-1", "198.51.100.1").status_code == 401
        assert _login(client, "spoof-2", "198.51.100.2").status_code == 401
        blocked = _login(client, "spoof-3", "198.51.100.3")
        assert blocked.status_code == 429
        assert "Retry-After" in blocked.headers
