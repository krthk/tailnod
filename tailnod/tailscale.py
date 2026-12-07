"""Tailscale identity lookups through the local tailscaled (no root needed)."""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass

TAILSCALE_BIN = "tailscale"


class TailscaleError(Exception):
    pass


@dataclass(frozen=True)
class Peer:
    """A tailnet node, as tailscaled reports it. Nothing here comes from the client."""

    stable_id: str
    name: str  # FQDN without trailing dot, e.g. "devbox.example-tn.ts.net"
    owner: str  # login name; tagged nodes report a synthetic owner
    tags: tuple[str, ...]
    os: str

    @property
    def short_name(self) -> str:
        return self.name.split(".", 1)[0]

    def in_tailnet(self, suffix: str) -> bool:
        """True when the node belongs to the tailnet with MagicDNS suffix `suffix`."""
        suffix = suffix.strip(".").lower()
        label, _, rest = self.name.lower().partition(".")
        return bool(suffix) and bool(label) and rest == suffix


def _run(args: list[str], timeout: float = 5.0) -> str:
    try:
        out = subprocess.run(
            [TAILSCALE_BIN, *args],
            check=True,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except FileNotFoundError as e:
        raise TailscaleError("tailscale CLI not found") from e
    except subprocess.TimeoutExpired as e:
        raise TailscaleError(f"tailscale {args[0]} timed out") from e
    except subprocess.CalledProcessError as e:
        raise TailscaleError(f"tailscale {args[0]} failed: {e.stderr.strip()[:200]}") from e
    return out.stdout


def parse_whois(data: dict) -> Peer:
    node = data.get("Node") or {}
    user = data.get("UserProfile") or {}
    hostinfo = node.get("Hostinfo") or {}
    stable_id = str(node.get("StableID") or "")
    name = str(node.get("Name") or "").rstrip(".")
    if not stable_id or not name:
        raise TailscaleError("whois returned no node identity")
    return Peer(
        stable_id=stable_id,
        name=name,
        owner=str(user.get("LoginName") or ""),
        tags=tuple(sorted(node.get("Tags") or ())),
        os=str(hostinfo.get("OS") or ""),
    )


def _json(text: str) -> dict:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        raise TailscaleError("tailscale returned malformed JSON") from e
    if not isinstance(data, dict):
        raise TailscaleError("tailscale returned unexpected JSON")
    return data


def whois(ip: str) -> Peer:
    """Identify the tailnet node behind a peer IP address."""
    return parse_whois(_json(_run(["whois", "--json", "--", ip])))


def self_status() -> dict:
    return _json(_run(["status", "--json", "--peers=false"]))


def self_ipv4() -> str:
    for line in _run(["ip", "-4"]).splitlines():
        line = line.strip()
        if line:
            return line
    raise TailscaleError("no Tailscale IPv4 address")


def magicdns_suffix() -> str:
    suffix = str(self_status().get("MagicDNSSuffix") or "").strip(".")
    if not suffix:
        raise TailscaleError("MagicDNS suffix unavailable; enable MagicDNS")
    return suffix
