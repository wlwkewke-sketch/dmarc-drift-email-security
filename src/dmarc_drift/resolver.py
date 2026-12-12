"""DNS record access: offline fixtures and a scoped live resolver.

Both implementations answer the same small interface::

    resolver.txt(name) -> list[str]
    resolver.a(name)   -> list[str]
    resolver.mx(name)  -> list[str]

The live resolver only ever issues TXT queries. For the domain itself it
queries only names derived from the user-named domain (``_dmarc.``,
``_mta-sts.``, ``_smtp._tls.`` and ``<selector>._domainkey.``). While
expanding an SPF record it also follows ``include:``/``redirect=`` targets
with TXT lookups, because that is what SPF evaluation means; those lookups
stay subject to the rate limit, timeout and per-run query cap. Pass
``follow_includes=False`` to refuse every non-derived name instead.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from pathlib import Path

from dmarc_drift import _safe_json as safe_json
from dmarc_drift.scope import normalize_host

LookupFn = Callable[[str, str], list]


class ResolverError(Exception):
    """A lookup could not be completed (as opposed to returning no data)."""


def _norm(name: str) -> str:
    return normalize_host(str(name))


class FixtureResolver:
    """Answers TXT/A/MX queries from an in-memory mapping (offline)."""

    def __init__(self, records: dict | None = None) -> None:
        # records: {name: {"TXT": [...], "A": [...], "MX": [...]} or [...] (TXT)}
        self._records: dict[str, dict[str, list[str]]] = {}
        for name, value in (records or {}).items():
            self._records[_norm(name)] = self._coerce(value)

    @staticmethod
    def _coerce(value) -> dict[str, list[str]]:
        if value is None:
            return {}
        if isinstance(value, str):
            return {"TXT": [value]}
        if isinstance(value, (list, tuple)):
            return {"TXT": ["" if item is None else str(item) for item in value]}
        if isinstance(value, dict):
            out: dict[str, list[str]] = {}
            for rtype, rdata in value.items():
                if isinstance(rdata, str):
                    out[str(rtype).upper()] = [rdata]
                elif isinstance(rdata, (list, tuple)):
                    out[str(rtype).upper()] = [str(item) for item in rdata]
                elif rdata is not None:
                    out[str(rtype).upper()] = [str(rdata)]
            return out
        return {"TXT": [str(value)]}

    def names(self) -> list[str]:
        return sorted(self._records)

    def _get(self, name: str, rtype: str) -> list[str]:
        rtype = rtype.upper()
        current = _norm(name)
        seen: set[str] = set()
        while current and current not in seen:
            seen.add(current)
            entry = self._records.get(current)
            if entry is None:
                return []
            direct = entry.get(rtype, [])
            if direct:
                return list(direct)
            if rtype == "CNAME":
                return []
            targets = entry.get("CNAME", [])
            if not targets:
                return []
            current = _norm(str(targets[0]).strip())
        return []

    def txt(self, name: str) -> list[str]:
        return self._get(name, "TXT")

    def a(self, name: str) -> list[str]:
        return self._get(name, "A")

    def aaaa(self, name: str) -> list[str]:
        return self._get(name, "AAAA")

    def mx(self, name: str) -> list[str]:
        return self._get(name, "MX")

    def has_name(self, name: str) -> bool:
        return _norm(name) in self._records


_QUERY_NAME_RE = re.compile(r"^[a-z0-9_-]+(\.[a-z0-9_-]+)*$")


def _valid_query_name(name: str) -> bool:
    return bool(name) and len(name) <= 253 and bool(_QUERY_NAME_RE.match(name))


def _is_derived_name(name: str, roots: set[str]) -> bool:
    if name in roots:
        return True
    for root in roots:
        if name in (
            f"_dmarc.{root}",
            f"_mta-sts.{root}",
            f"_smtp._tls.{root}",
        ):
            return True
        if name.endswith(f"._domainkey.{root}") and len(name) > len(root) + 13:
            selector = name[: -(len(root) + 13)]
            if selector and all(selector.split(".")):
                return True
    return False


class LiveResolver:
    """TXT-only live resolver for user-named domains.

    ``lookup_fn(name, rdtype) -> list[str]`` may be injected (tests, alternate
    transports). Without one, dnspython is used. ``delay`` seconds are waited
    before each query after the first (rate limit); ``timeout`` bounds each
    query; ``max_queries`` caps the total for the run. With
    ``follow_includes`` (default) any syntactically valid name may be asked
    for TXT, which is how SPF ``include:``/``redirect=`` chains get expanded;
    without it only names derived from the named domains are allowed.
    """

    def __init__(
        self,
        domains,
        lookup_fn: LookupFn | None = None,
        timeout: float = 5.0,
        delay: float = 0.2,
        max_queries: int = 500,
        follow_includes: bool = True,
    ) -> None:
        self._roots = {_norm(d) for d in domains if _norm(d)}
        self._lookup_fn = lookup_fn
        self._timeout = timeout
        self._delay = max(0.0, delay)
        self._max_queries = max_queries
        self._follow_includes = follow_includes
        self._queries = 0
        self._cache: dict[tuple[str, str], list[str]] = {}

    @property
    def queries_made(self) -> int:
        return self._queries

    def in_scope_name(self, name: str) -> bool:
        return _is_derived_name(_norm(name), self._roots)

    def txt(self, name: str) -> list[str]:
        return self._query(name, "TXT")

    def a(self, name: str) -> list[str]:
        # Live mode is TXT-only by design; A lookups refuse rather than query.
        raise ResolverError("live resolver answers TXT queries only")

    def mx(self, name: str) -> list[str]:
        raise ResolverError("live resolver answers TXT queries only")

    def _query(self, name: str, rdtype: str) -> list[str]:
        normalized = _norm(name)
        if rdtype == "TXT" and self._follow_includes:
            if not _valid_query_name(normalized):
                raise ResolverError(
                    f"refusing TXT lookup for {normalized!r}: "
                    "not a valid domain name"
                )
        elif not self.in_scope_name(normalized):
            raise ResolverError(
                f"refusing TXT lookup for {normalized!r}: not derived from a "
                "domain named on the command line"
            )
        key = (normalized, rdtype)
        if key in self._cache:
            return list(self._cache[key])
        if self._queries >= self._max_queries:
            raise ResolverError("live query ceiling reached for this run")
        if self._queries and self._delay:
            time.sleep(self._delay)
        self._queries += 1
        if self._lookup_fn is not None:
            result = list(self._lookup_fn(normalized, rdtype) or [])
        else:
            result = self._dnspython_query(normalized, rdtype)
        self._cache[key] = result
        return list(result)

    def _dnspython_query(self, name: str, rdtype: str) -> list[str]:
        try:
            import dns.resolver  # lazy: offline use never imports dnspython
        except ImportError as exc:  # pragma: no cover - exercised via message
            raise ResolverError(
                "live mode needs dnspython; install the package or use --from-fixture"
            ) from exc
        resolver = dns.resolver.Resolver()
        resolver.lifetime = self._timeout
        try:
            answers = resolver.resolve(name, rdtype, raise_on_no_answer=False)
        except Exception as exc:
            # NXDOMAIN and friends mean "no data", not a tool failure.
            if exc.__class__.__name__ in ("NXDOMAIN", "NoAnswer", "NoNameservers"):
                return []
            raise ResolverError(f"DNS lookup failed for {name}: {exc}") from exc
        out: list[str] = []
        for answer in answers or []:
            if rdtype == "TXT":
                # dnspython renders TXT as quoted character-strings; join them.
                text = answer.to_text().strip()
                if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
                    text = text[1:-1].replace('" "', "")
                out.append(text)
            else:  # pragma: no cover - TXT-only by design
                out.append(answer.to_text())
        return out


# --------------------------------------------------------------------------
# Fixture-file parsing (JSON mapping, or a small zone-like text subset)
# --------------------------------------------------------------------------

_ZONE_LINE_RE = re.compile(
    r'^\s*(?P<name>\S+)\.?\s+'
    r'(?:(?P<ttl>\d+)\s+)?'
    r'(?:IN\s+)?'
    r'(?P<rtype>TXT|A|AAAA|MX|CNAME)\s+'
    r'(?P<rdata>.*\S)\s*$',
    re.IGNORECASE,
)


def _strip_quotes(text: str) -> str:
    text = text.strip()
    parts = re.findall(r'"([^"]*)"', text)
    if parts:
        return "".join(parts)
    return text.strip('"')


def parse_zone_text(text: str, origin: str | None = None) -> dict:
    """Parse a tolerant subset of zone-file text into resolver records.

    Supported lines: ``name [ttl] [IN] TYPE rdata`` with TYPE one of
    TXT/A/AAAA/MX/CNAME, ``$ORIGIN <name>`` directives, ``;`` comments and
    blank lines. TXT rdata may be one or more quoted strings (concatenated).
    Lines outside this subset are skipped; callers that need strictness
    should use JSON fixtures.
    """
    records: dict[str, dict[str, list[str]]] = {}
    current_origin = _norm(origin) if origin else ""

    def qualify(name: str) -> str:
        if name == "@":
            return current_origin
        if name.endswith("."):
            return _norm(name)
        if current_origin:
            return _norm(f"{name}.{current_origin}")
        return _norm(name)

    # Join parenthesised multi-line records, and handle a trailing ';' comment
    # only outside quotes is overkill here; zone fixtures in tests keep it
    # simple and document the subset.
    joined: list[str] = []
    buffer = ""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if buffer:
            buffer += " " + line
            if ")" in line:
                joined.append(buffer.replace("(", " ").replace(")", " "))
                buffer = ""
            continue
        if "(" in line and ")" not in line:
            buffer = line.replace("(", " ")
            continue
        joined.append(raw_line)

    for raw_line in joined:
        line = raw_line.strip()
        if not line or line.startswith(";"):
            continue
        if line.upper().startswith("$ORIGIN"):
            parts = line.split()
            if len(parts) >= 2:
                current_origin = _norm(parts[1])
            continue
        if line.startswith("$"):
            continue
        match = _ZONE_LINE_RE.match(line)
        if not match:
            continue
        name = qualify(match.group("name"))
        if not name:
            continue
        rtype = match.group("rtype").upper()
        rdata = match.group("rdata").strip()
        if rtype == "TXT":
            rdata = _strip_quotes(rdata)
        entry = records.setdefault(name, {})
        bucket = entry.setdefault("TXT" if rtype == "TXT" else rtype, [])
        if rdata not in bucket:
            bucket.append(rdata)
    return records


MAX_FIXTURE_BYTES = 25_000_000


def load_fixture_file(path) -> FixtureResolver:
    """Load a JSON record mapping or zone-like text fixture from ``path``."""
    file_path = Path(path)
    if file_path.stat().st_size > MAX_FIXTURE_BYTES:
        raise ResolverError(f"fixture {file_path} is larger than 25 MB")
    text = file_path.read_text(encoding="utf-8", errors="replace")
    suffix = file_path.suffix.lower()
    data = None
    parsed_json = False
    try:
        data = safe_json.loads(text)
        parsed_json = True
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        if suffix == ".json":
            raise ResolverError(
                f"fixture {file_path} is not valid JSON: {exc}"
            ) from exc
    if parsed_json and not isinstance(data, (dict, list)):
        raise ResolverError(
            f"fixture {file_path} must be a JSON object or array, "
            "or zone-like text"
        )
    if isinstance(data, dict):
        # Tolerate a wrapping {"records": {...}} shape.
        inner = data.get("records")
        if isinstance(inner, dict) and set(data) <= {"records", "origin", "fetched_at"}:
            data = inner
        return FixtureResolver(data)  # type: ignore[arg-type]
    if isinstance(data, list):
        # Tolerate a list of {"name": ..., "type": ..., "value"/"data": ...}.
        records: dict[str, dict[str, list[str]]] = {}
        for item in data:
            if not isinstance(item, dict) or "name" not in item:
                continue
            rtype = str(item.get("type", "TXT")).upper()
            value = item.get("value", item.get("data", ""))
            bucket = records.setdefault(_norm(str(item["name"])), {}).setdefault(
                rtype, []
            )
            bucket.append(str(value))
        return FixtureResolver(records)
    return FixtureResolver(parse_zone_text(text))
