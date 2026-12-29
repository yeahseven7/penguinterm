"""Integration tests for the DNS-pinned transport used by probes and peer transfers.

Each test runs a real local server on 127.0.0.1 and connects to it under an
unresolvable hostname (the transport is told where to connect), so the tests
prove the transport pins the address while preserving Host/SNI.
"""
import asyncio
import datetime
import json
import os
import ssl
import sys
import tempfile
from types import SimpleNamespace

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("PENGUINTERM_DATA_DIR", tempfile.mkdtemp(prefix="penguinterm-test-"))

from backend import main
from backend.file_transfer.service import PinnedHttpxTransport

PINNED_HOST = "penguinterm.test.invalid"


class _HttpProtocol(asyncio.Protocol):
    def __init__(self, seen):
        self.seen = seen

    def connection_made(self, transport):
        self.transport = transport

    def data_received(self, data):
        head = data.split(b"\r\n\r\n", 1)[0].decode("latin-1")
        for line in head.split("\r\n")[1:]:
            if line.lower().startswith("host:"):
                self.seen["host"] = line.split(":", 1)[1].strip()
        body = json.dumps({"service": "PenguinTerm", "version": "1.0.0",
                           "platform": "linux"}).encode()
        self.transport.write(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
            + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body
        )
        self.transport.close()


def _self_signed(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, PINNED_HOST)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(PINNED_HOST)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    return cert_path, key_path


@pytest.mark.anyio
async def test_pinned_transport_connects_to_pinned_ip_with_original_host():
    seen = {}
    loop = asyncio.get_running_loop()
    server = await loop.create_server(lambda: _HttpProtocol(seen), "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        transport = PinnedHttpxTransport(PINNED_HOST, "127.0.0.1", port, verify=False)
        async with httpx.AsyncClient(transport=transport, timeout=5, trust_env=False) as client:
            resp = await client.get(f"http://{PINNED_HOST}:{port}/api/health")
        assert resp.status_code == 200
        assert resp.json()["service"] == "PenguinTerm"
        assert seen["host"] == f"{PINNED_HOST}:{port}"
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.anyio
async def test_pinned_transport_tls_sends_sni_and_honors_verify(tmp_path):
    cert_path, key_path = _self_signed(tmp_path)
    seen = {}
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert_path), str(key_path))

    def _sni(sslobj, server_name, _ctx):
        seen["sni"] = server_name

    ctx.sni_callback = _sni
    loop = asyncio.get_running_loop()
    server = await loop.create_server(lambda: _HttpProtocol(seen), "127.0.0.1", 0, ssl=ctx)
    port = server.sockets[0].getsockname()[1]
    try:
        transport = PinnedHttpxTransport(PINNED_HOST, "127.0.0.1", port, verify=False)
        async with httpx.AsyncClient(transport=transport, verify=False, timeout=5, trust_env=False) as client:
            resp = await client.get(f"https://{PINNED_HOST}:{port}/api/health")
        assert resp.status_code == 200
        assert seen["sni"] == PINNED_HOST

        strict = PinnedHttpxTransport(PINNED_HOST, "127.0.0.1", port, verify=True)
        async with httpx.AsyncClient(transport=strict, verify=True, timeout=5, trust_env=False) as client:
            with pytest.raises(Exception):
                await client.get(f"https://{PINNED_HOST}:{port}/api/health")
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.anyio
async def test_probe_uses_pinned_transport_and_tls_verify_setting(monkeypatch):
    captured = {}

    def fake_transport(hostname, address, port, verify=False):
        captured.update(hostname=hostname, address=address, port=port, verify=verify)

        def handler(request):
            captured["url_host"] = request.headers.get("host")
            return httpx.Response(200, json={"service": "PenguinTerm", "version": "1.0.0",
                                             "platform": "linux"})
        return httpx.MockTransport(handler)

    monkeypatch.setattr(main, "PinnedHttpxTransport", fake_transport)
    monkeypatch.setattr(main, "_saved_server_host_exists", lambda host: False)
    monkeypatch.setattr(main.socket, "getaddrinfo", lambda *a, **kw: [
        (2, 1, 6, "", ("93.184.216.34", 0)),
    ])

    monkeypatch.setattr(main, "cfg", SimpleNamespace(
        get=lambda key, default=None: True if key == "probe_tls_verify" else default))
    result = await main._probe("example.com", 8443, True)
    assert result["reachable"] is True
    assert captured == {"hostname": "example.com", "address": "93.184.216.34",
                        "port": 8443, "verify": True,
                        "url_host": "example.com:8443"}

    monkeypatch.setattr(main, "cfg", SimpleNamespace(
        get=lambda key, default=None: False if key == "probe_tls_verify" else default))
    await main._probe("example.com", 8443, True)
    assert captured["verify"] is False
