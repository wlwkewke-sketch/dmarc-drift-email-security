"""Reusable scope guard: allow-list matching for authorized targets.

Copy this module into real tools unchanged (or import it) and enforce it
before any network access. Matching rules:

- ``example.com`` matches only ``example.com`` -- NOT ``api.example.com``
  and NOT ``evil-example.com`` (matching is anchored on label boundaries).
- ``*.example.com`` matches any proper subdomain, e.g. ``api.example.com``
  and ``deep.api.example.com``, but not the apex ``example.com`` itself
  and not ``evil-example.com``.
- Bare IPs (``192.0.2.10``, ``2001:db8::1``) match only themselves.
- CIDR ranges (``192.0.2.0/24``, ``2001:db8::/32``) match addresses inside
  the range (IPv4 and IPv6).
- Targets may be bare hosts or URLs; scheme, credentials, port, path,
  query, and fragment are stripped (``https://api.example.com:8443/x``
  is checked as ``api.example.com``).

An empty scope matches nothing (default deny).
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Iterator
from pathlib import Path
from urllib.parse import urlparse

__all__ = [
    "OutOfScopeError",
    "Scope",
    "extract_host",
    "load_scope_file",
    "normalize_host",
]


class OutOfScopeError(ValueError):
    """Raised when a target falls outside the authorized scope."""


def normalize_host(host: str) -> str:
    """Lowercase a host/IP literal and strip a trailing dot / brackets."""
    normalized = host.strip().lower().rstrip(".")
    if normalized.startswith("[") and normalized.endswith("]"):
        normalized = normalized[1:-1]
    if normalized and not normalized.isascii():
        try:
            normalized = normalized.encode("idna").decode("ascii")
        except UnicodeError:
            pass
    return normalized


def extract_host(target: str) -> str:
    """Extract the normalized host from a bare host, host:port, or URL.

    Returns ``""`` when no host can be extracted.
    """
    text = target.strip()
    if not text:
        return ""
    if "://" in text:
        return normalize_host(urlparse(text).hostname or "")
    candidate = text.split("/")[0].split("?")[0].split("#")[0]
    candidate = candidate.rsplit("@", 1)[-1]
    if candidate.startswith("["):
        end = candidate.find("]")
        if end == -1:
            return ""
        return normalize_host(candidate[1:end])
    if candidate.count(":") >= 2:
        # Bare IPv6 literal (no brackets, no port).
        return normalize_host(candidate)
    if ":" in candidate:
        host_part, port = candidate.rsplit(":", 1)
        if port.isdigit():
            candidate = host_part
    return normalize_host(candidate)


def _is_valid_hostname(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    for label in host.split("."):
        if not 1 <= len(label) <= 63:
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
        if any(not (char.isalnum() or char in "-_") for char in label):
            return False
    return True


def _flatten_entries(entries: Iterable[str] | str) -> Iterator[str]:
    if isinstance(entries, str):
        entries = [entries]
    for item in entries:
        for part in str(item).split(","):
            part = part.strip()
            if part:
                yield part


class Scope:
    """An allow-list of hostnames, wildcard domains, IPs, and CIDRs."""

    def __init__(self, entries: Iterable[str] | str | None = None) -> None:
        self._hosts: set[str] = set()
        self._wildcard_suffixes: set[str] = set()
        self._networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self._entries: list[str] = []
        if entries is not None:
            for entry in _flatten_entries(entries):
                self._add(entry)

    # -- constructors -----------------------------------------------------

    @classmethod
    def from_lines(cls, lines: Iterable[str], source: str = "<scope>") -> Scope:
        """Build a scope from lines, ignoring blanks and ``#`` comments."""
        scope = cls()
        for lineno, raw in enumerate(lines, start=1):
            entry = raw.split("#", 1)[0].strip()
            if entry:
                # A line may also carry comma-separated entries.
                for part in _flatten_entries([entry]):
                    scope._add(part, source=f"{source}:{lineno}")
        return scope

    @classmethod
    def from_file(cls, path: str | Path) -> Scope:
        """Build a scope from a scope file (one entry per line)."""
        scope_path = Path(path)
        lines = scope_path.read_text(encoding="utf-8", errors="replace").splitlines()
        return cls.from_lines(lines, source=str(scope_path))

    # -- inspection ---------------------------------------------------------

    @property
    def entries(self) -> tuple[str, ...]:
        return tuple(self._entries)

    def __len__(self) -> int:
        return len(self._entries)

    def __contains__(self, target: str) -> bool:
        return self.is_in_scope(target)

    def __repr__(self) -> str:
        return f"Scope(entries={self._entries!r})"

    # -- matching -----------------------------------------------------------

    def is_in_scope(self, target: str) -> bool:
        """Return True iff ``target`` is inside this allow-list.

        Anchored matching: ``example.com`` does not match
        ``evil-example.com``; ``*.example.com`` matches
        ``api.example.com`` via a ``"." + suffix`` boundary check.
        """
        if not self._entries:
            return False
        host = extract_host(target)
        if not host:
            return False
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            address = None
        if address is not None:
            return any(
                address.version == network.version and address in network
                for network in self._networks
            )
        if not _is_valid_hostname(host):
            return False
        if host in self._hosts:
            return True
        return any(host.endswith("." + suffix) for suffix in self._wildcard_suffixes)

    def assert_in_scope(self, target: str) -> None:
        """Raise :class:`OutOfScopeError` if ``target`` is out of scope."""
        if not self.is_in_scope(target):
            raise OutOfScopeError(
                f"Target is outside the authorized scope: {target!r}"
            )

    def filter_in_scope(self, targets: Iterable[str]) -> list[str]:
        """Return only the targets that are in scope, order preserved."""
        return [target for target in targets if self.is_in_scope(target)]

    # -- internals ----------------------------------------------------------

    def _add(self, entry: str, source: str = "<scope>") -> None:
        text = entry.strip()
        if not text:
            return
        if "/" in text:
            try:
                network = ipaddress.ip_network(text, strict=False)
            except ValueError as exc:
                raise ValueError(
                    f"Invalid scope entry {text!r} in {source}: {exc}"
                ) from exc
            self._networks.append(network)
            self._entries.append(str(network))
            return
        if text.startswith("*."):
            suffix = normalize_host(text[2:])
            if "*" in suffix or not _is_valid_hostname(suffix):
                raise ValueError(f"Invalid scope entry {text!r} in {source}")
            self._wildcard_suffixes.add(suffix)
            self._entries.append(f"*.{suffix}")
            return
        if "*" in text:
            raise ValueError(
                f"Invalid scope entry {text!r} in {source}: "
                "'*' is only supported as a leading '*.' prefix"
            )
        host = normalize_host(text)
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            address = None
        if address is not None:
            bits = 32 if address.version == 4 else 128
            self._networks.append(ipaddress.ip_network(f"{address}/{bits}"))
            self._entries.append(str(address))
            return
        if not _is_valid_hostname(host):
            raise ValueError(f"Invalid scope entry {text!r} in {source}")
        self._hosts.add(host)
        self._entries.append(host)


def load_scope_file(path: str | Path) -> Scope:
    """Convenience wrapper for :meth:`Scope.from_file`."""
    return Scope.from_file(path)
