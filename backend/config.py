"""PenguinTerm server configuration.

Configuration is stored as JSON in the platform-specific data directory.
Nothing in the source tree needs to be edited by the user; `penguinterm
configure` / the installers generate this file, and the Settings page can
update it at runtime (a restart is required for bind/TLS changes).
"""
from __future__ import annotations

import ipaddress
import json
import os
import sys
import secrets
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

APP_NAME = "PenguinTerm"
APP_VERSION = "1.0.0"
DEFAULT_PORT = 8443


def data_dir() -> Path:
    """Platform-appropriate per-user data directory."""
    env = os.environ.get("PENGUINTERM_DATA_DIR")
    if env:
        d = Path(env)
    elif sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local"))
        d = Path(base) / APP_NAME
    elif sys.platform == "darwin":
        d = Path.home() / "Library" / "Application Support" / APP_NAME
    else:
        xdg = os.environ.get("XDG_DATA_HOME", str(Path.home() / ".local" / "share"))
        d = Path(xdg) / "penguinterm"
    d.mkdir(parents=True, exist_ok=True)
    return d


def project_root() -> Path:
    return Path(__file__).resolve().parent.parent


DEFAULTS: dict[str, Any] = {
    # network
    "host": "0.0.0.0",
    "port": DEFAULT_PORT,
    "tls": True,
    # terminal
    "scrollback_lines": 5000,
    "max_sessions": 16,
    "max_output_buffer": 2_000_000,  # bytes kept per session for replay
    # security
    "restricted_mode": True,          # on by default for remote users
    "allow_owner_full_shell": True,   # owner's local terminals are unrestricted
    "max_upload_bytes": 512 * 1024 * 1024,
    "remote_cwd_jail": "home",        # 'home' | 'path' | 'none'  (remote sessions only)
    "remote_cwd_jail_path": "",
    # compatibility layer
    "compat_layer": False,            # optional Linux<->Windows command aliases
    "probe_tls_verify": False,        # verify TLS certs when probing servers (self-signed inflates fail)
    "allow_private_server_hosts": False,  # opt in to LAN/Tailscale/ULA saved servers (loopback stays blocked)
    # reverse proxy / client identity (empty = never trust forwarded headers)
    "trusted_proxies": [],            # list of proxy IPs/CIDRs allowed to set X-Forwarded-For
    "websocket_allowed_origins": [],  # extra browser Origins allowed to open WebSockets
    # networking helpers
    "public_ip_service": "https://api.ipify.org",
    "relay_url": "",                  # optional self-hosted relay, e.g. wss://relay.example.com/ws
    "zerotier_enabled": False,
    "tailscale_enabled": False,
    # housekeeping
    "session_idle_minutes": 0,        # 0 = never reap idle sessions
    "log_level": "INFO",
}


def parse_trusted_proxies(value: Any) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    """Validate the trusted_proxies setting into IP networks.

    Accepts a list of IP addresses or CIDR ranges (IPv4 or IPv6). Anything else
    raises ValueError so malformed configuration fails loudly instead of
    silently leaving the proxy list empty or broad.
    """
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise ValueError("trusted_proxies must be a list of IP addresses or CIDR ranges")
    networks = []
    for entry in value:
        if not isinstance(entry, str) or not entry.strip():
            raise ValueError(f"Invalid trusted_proxies entry: {entry!r}")
        try:
            network = ipaddress.ip_network(entry.strip(), strict=False)
        except ValueError as exc:
            raise ValueError(f"Invalid trusted_proxies entry: {entry!r}") from exc
        if isinstance(network, ipaddress.IPv6Network) and network.prefixlen >= 96:
            mapped = network.network_address.ipv4_mapped
            if mapped is not None:
                network = ipaddress.ip_network(f"{mapped}/{network.prefixlen - 96}",
                                               strict=False)
        networks.append(network)
    return tuple(networks)


def parse_allowed_origins(value: Any) -> tuple[str, ...]:
    """Validate websocket_allowed_origins into canonical http(s) origins.

    Each entry must be an explicit origin (scheme://host[:port]); paths,
    queries, credentials and wildcards are rejected so a malformed config
    fails loudly instead of silently allowing or widening WebSocket origins.
    """
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise ValueError("websocket_allowed_origins must be a list of http(s) origins")
    origins: list[str] = []
    for entry in value:
        if not isinstance(entry, str) or not entry.strip():
            raise ValueError(f"Invalid websocket_allowed_origins entry: {entry!r}")
        candidate = entry.strip()
        try:
            parsed = urlsplit(candidate)
            port = parsed.port
        except ValueError as exc:
            raise ValueError(f"Invalid websocket_allowed_origins entry: {entry!r}") from exc
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"Invalid websocket_allowed_origins entry: {entry!r}")
        if (parsed.username or parsed.password or parsed.path not in ("", "/")
                or parsed.query or parsed.fragment):
            raise ValueError(f"Invalid websocket_allowed_origins entry: {entry!r}")
        scheme = parsed.scheme.lower()
        host = parsed.hostname.lower()
        bracketed = f"[{host}]" if ":" in host else host
        default_port = 443 if scheme == "https" else 80
        netloc = bracketed if port in (None, default_port) else f"{bracketed}:{port}"
        origins.append(f"{scheme}://{netloc}")
    return tuple(origins)


class Config:
    def __init__(self, path: Path | None = None):
        self.path = path or (data_dir() / "config.json")
        self._values: dict[str, Any] = dict(DEFAULTS)
        if self.path.exists():
            try:
                with open(self.path, "r", encoding="utf-8") as fh:
                    self._values.update(json.load(fh))
            except Exception:
                # A corrupt config must not prevent startup; back it up and use defaults.
                try:
                    self.path.replace(self.path.with_suffix(".corrupt.json"))
                except OSError:
                    pass
        try:
            parse_trusted_proxies(self._values.get("trusted_proxies", []))
            parse_allowed_origins(self._values.get("websocket_allowed_origins", []))
        except ValueError as exc:
            raise ValueError(f"Invalid configuration in {self.path}: {exc}") from exc
        # Ensure a stable install token exists (used for relay rendezvous).
        token_path = self.path.parent / "install.token"
        if not token_path.exists():
            token_path.write_text(secrets.token_hex(16), encoding="utf-8")

    # ------------------------------------------------------------------
    def get(self, key: str, default: Any = None) -> Any:
        return self._values.get(key, DEFAULTS.get(key, default))

    def set(self, key: str, value: Any, persist: bool = True) -> None:
        self._values[key] = value
        if persist:
            self.save()

    def as_dict(self) -> dict[str, Any]:
        return dict(self._values)

    def update(self, patch: dict[str, Any], persist: bool = True) -> None:
        for key, value in patch.items():
            if key in DEFAULTS:
                self._values[key] = value
        if persist:
            self.save()

    def save(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self._values, fh, indent=2, sort_keys=True)
        tmp.replace(self.path)

    # ------------------------------------------------------------------
    @property
    def inbox_dir(self) -> Path:
        d = data_dir() / "transfers" / "inbox"
        d.mkdir(parents=True, exist_ok=True)
        return d

    @property
    def outbox_dir(self) -> Path:
        d = data_dir() / "transfers" / "outbox"
        d.mkdir(parents=True, exist_ok=True)
        return d

    @property
    def shim_dir(self) -> Path:
        """PATH-interposition directory for restricted mode (external commands only)."""
        d = data_dir() / "shim"
        d.mkdir(parents=True, exist_ok=True)
        return d

    @property
    def tls_dir(self) -> Path:
        d = data_dir() / "tls"
        d.mkdir(parents=True, exist_ok=True)
        return d

    @property
    def db_path(self) -> Path:
        return data_dir() / "penguinterm.db"


_config: Config | None = None


def get_config() -> Config:
    global _config
    if _config is None:
        _config = Config()
    return _config
