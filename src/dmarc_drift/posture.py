"""Combine DMARC, SPF, DKIM, MTA-STS and TLS-RPT into one domain posture.

The posture dict is the unit stored in snapshots and compared by ``diff``.
Findings are computed once, at snapshot/audit time, and stored alongside
the normalized records they were derived from.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime

from dmarc_drift import __version__
from dmarc_drift.dkim import audit_dkim, parse_dkim_record
from dmarc_drift.dmarc import audit_dmarc, is_dmarc_record, parse_dmarc_record
from dmarc_drift.findings import Finding
from dmarc_drift.resolver import FixtureResolver
from dmarc_drift.scope import normalize_host
from dmarc_drift.spf import audit_spf, evaluate_spf, is_spf_record, parse_spf_record

SCHEMA_VERSION = 1


def _txt(resolver, name: str) -> tuple[list[str], str | None]:
    """TXT lookup that reports failure instead of faking an empty answer.

    Returns ``(texts, error)``; ``error`` is None on success. A failed
    lookup (timeout, refused name, broken resolver) means "unknown", never
    "no record", so callers must not turn it into a missing-record finding.
    """
    try:
        raw = resolver.txt(name) or []
        texts = [t if isinstance(t, str) else str(t) for t in raw if t is not None]
        return texts, None
    except Exception as exc:  # a resolver must not crash a whole snapshot run
        return [], f"{name}: {exc}"


_SERVICE_MAILTO_RE = re.compile(
    r"^mailto:[^@\s,;]+@[^@\s,;]+$", re.IGNORECASE
)


def _service_tags(text) -> tuple[dict, list, bool]:
    """Tags of one service TXT record; also reports duplicate tag names."""
    tags: dict[str, str] = {}
    order: list[str] = []
    duplicate = False
    if not isinstance(text, str):
        return tags, order, True
    for chunk in text.split(";"):
        chunk = chunk.strip()
        if not chunk or "=" not in chunk:
            continue
        key, value = chunk.split("=", 1)
        key = key.strip().lower()
        if not key:
            continue
        if key in tags:
            duplicate = True
            continue
        tags[key] = value.strip()
        order.append(key)
    return tags, order, duplicate


def _parse_mtasts(texts: list) -> dict:
    if isinstance(texts, str):
        texts = [texts]
    present = bool(texts)
    raw = texts[0] if present else ""
    tags, order, duplicate = _service_tags(raw)
    sts_id = tags.get("id", "")
    valid = bool(
        present
        and len(texts) == 1
        and not duplicate
        and order[:1] == ["v"]
        and tags.get("v") == "STSv1"
        and sts_id
        and not any(char.isspace() for char in sts_id)
    )
    return {
        "present": present,
        "raw": raw if isinstance(raw, str) else str(raw),
        "id": sts_id,
        "valid": valid,
    }


def _parse_tlsrpt(texts: list) -> dict:
    if isinstance(texts, str):
        texts = [texts]
    present = bool(texts)
    raw = texts[0] if present else ""
    tags, order, duplicate = _service_tags(raw)
    rua = tags.get("rua", "")
    uris = [part.strip() for part in rua.split(",") if part.strip()]
    valid = bool(
        present
        and len(texts) == 1
        and not duplicate
        and order[:1] == ["v"]
        and tags.get("v") == "TLSRPTv1"
        and uris
        and all(_SERVICE_MAILTO_RE.match(uri) for uri in uris)
    )
    return {
        "present": present,
        "raw": raw if isinstance(raw, str) else str(raw),
        "rua": rua,
        "valid": valid,
    }


def _discover_selectors(resolver, domain: str, explicit: list) -> list[str]:
    selectors = [
        normalize_host(str(s)) for s in explicit if str(s).strip()
    ]
    if isinstance(resolver, FixtureResolver):
        suffix = f"._domainkey.{domain}"
        for name in resolver.names():
            if name.endswith(suffix):
                selector = name[: -len(suffix)]
                if (
                    selector
                    and all(selector.split("."))
                    and selector not in selectors
                ):
                    selectors.append(selector)
    return sorted(set(selectors))


def build_domain_posture(domain: str, resolver, selectors=(),
                         max_depth: int = 20) -> dict:
    """Read every signal for one domain through ``resolver``."""
    domain = normalize_host(domain)
    findings: list[Finding] = []
    resolver_errors: list[str] = []

    apex_texts, apex_error = _txt(resolver, domain)
    if apex_error:
        resolver_errors.append(apex_error)
    dmarc_texts, dmarc_error = _txt(resolver, f"_dmarc.{domain}")
    if dmarc_error:
        resolver_errors.append(dmarc_error)
    findings.extend(
        audit_dmarc(
            domain,
            dmarc_texts,
            apex_texts,
            dmarc_unknown=dmarc_error is not None,
            apex_unknown=apex_error is not None,
        )
    )

    dmarc_dict = None
    dmarc_records = [t for t in dmarc_texts if is_dmarc_record(t)]
    if len(dmarc_records) == 1:
        dmarc_dict = parse_dmarc_record(dmarc_records[0]).to_dict()
    elif dmarc_records:
        dmarc_dict = {
            "raw": "",
            "tags": {},
            "errors": [f"{len(dmarc_records)} DMARC records"],
            "warnings": [],
            "valid": False,
            "effective_policy": "",
            "effective_subdomain_policy": "",
            "effective_nonexistent_subdomain_policy": "",
            "bimi_dmarc_ready": False,
            "count": len(dmarc_records),
        }

    if apex_error is not None:
        tree = None
        tree_summary = {
            "total_lookups": 0,
            "total_voids": 0,
            "complete": False,
            "void_complete": False,
            "has_cycle": False,
            "cycle_paths": [],
            "errors": [],
            "warnings": [],
            "top_contributors": [],
        }
    else:
        tree = evaluate_spf(domain, resolver, max_depth=max_depth)
        tree_summary = {
            "total_lookups": tree.total_lookups,
            "total_voids": tree.total_voids,
            "complete": tree.complete,
            "void_complete": tree.void_complete,
            "has_cycle": tree.has_cycle,
            "cycle_paths": list(tree.cycle_paths),
            "errors": list(tree.errors),
            "warnings": list(tree.warnings),
            "top_contributors": tree.top_contributors(),
        }
    findings.extend(
        audit_spf(domain, apex_texts, tree_summary, unknown=apex_error is not None)
    )

    spf_texts = [t for t in apex_texts if is_spf_record(t)]
    spf_dict = None
    if len(spf_texts) == 1:
        parsed = parse_spf_record(spf_texts[0])
        spf_dict = parsed.to_dict()
        spf_dict["tree_summary"] = tree_summary
        spf_dict["lookup_count"] = (
            tree.total_lookups if tree is not None and tree.complete
            else parsed.top_level_lookup_count
        )
        spf_dict["lookup_count_complete"] = bool(tree is not None and tree.complete)
        spf_dict["void_count_complete"] = bool(
            tree is not None and tree.void_complete
        )
        spf_dict["void_count"] = (
            tree.total_voids if tree is not None and tree.void_complete else None
        )
    elif len(spf_texts) > 1:
        spf_dict = {
            "raw": spf_texts[0],
            "terms": [],
            "errors": [f"{len(spf_texts)} SPF records"],
            "valid": False,
            "all_qualifier": None,
            "redirect": None,
            "top_level_lookup_count": 0,
            "tree_summary": tree_summary,
            "lookup_count": None,
            "lookup_count_complete": False,
            "void_count_complete": False,
            "void_count": None,
            "count": len(spf_texts),
        }

    explicit_selectors = {
        normalize_host(str(s)) for s in selectors if str(s).strip()
    }
    dkim: dict[str, dict] = {}
    for selector in _discover_selectors(resolver, domain, list(selectors)):
        texts, sel_error = _txt(resolver, f"{selector}._domainkey.{domain}")
        if sel_error:
            resolver_errors.append(sel_error)
        record = parse_dkim_record(selector, texts)
        entry = record.to_dict()
        if sel_error:
            entry["error"] = sel_error
            dkim[selector] = entry
            continue
        dkim[selector] = entry
        findings.extend(
            audit_dkim(domain, selector, record,
                       expected=selector in explicit_selectors)
        )

    mtasts_texts, mtasts_error = _txt(resolver, f"_mta-sts.{domain}")
    if mtasts_error:
        resolver_errors.append(mtasts_error)
    tlsrpt_texts, tlsrpt_error = _txt(resolver, f"_smtp._tls.{domain}")
    if tlsrpt_error:
        resolver_errors.append(tlsrpt_error)
    mtasts = _parse_mtasts(mtasts_texts)
    tlsrpt = _parse_tlsrpt(tlsrpt_texts)
    if mtasts["present"] and not mtasts["valid"]:
        findings.append(
            Finding(
                domain,
                "MTA_STS_MALFORMED",
                "LOW",
                "MTA-STS TXT at _mta-sts is malformed",
                "A malformed _mta-sts record means senders cannot load a "
                "valid STSv1 policy for this domain.",
                mtasts["raw"],
                "Publish 'v=STSv1; id=<unique id>' at _mta-sts.<domain>.",
            )
        )
    if tlsrpt["present"] and not tlsrpt["valid"]:
        findings.append(
            Finding(
                domain,
                "TLS_RPT_MALFORMED",
                "LOW",
                "TLS-RPT TXT at _smtp._tls is malformed",
                "A malformed _smtp._tls record means receivers cannot "
                "find a valid rua address for TLS failure reports.",
                tlsrpt["raw"],
                "Publish 'v=TLSRPTv1; rua=mailto:<mailbox>' at _smtp._tls.<domain>.",
            )
        )

    return {
        "domain": domain,
        "dmarc": dmarc_dict,
        "spf": spf_dict,
        "dkim": dkim,
        "mtasts": mtasts,
        "tlsrpt": tlsrpt,
        "bimi_dmarc_ready": bool(dmarc_dict and dmarc_dict.get("bimi_dmarc_ready")),
        "findings": [finding.to_dict() for finding in findings],
        "resolver_errors": resolver_errors,
    }


def build_snapshot(domains, resolver, selectors=(), source: str = "fixture",
                   created_at: str | None = None, max_depth: int = 20) -> dict:
    """Build a snapshot dict for ``domains`` using ``resolver``."""
    if created_at is None:
        created_at = datetime.now(UTC).isoformat(timespec="seconds")
    domain_map: dict[str, dict] = {}
    for domain in domains:
        if not isinstance(domain, str):
            continue  # never invent a domain out of a wrong-typed entry
        normalized = normalize_host(domain)
        if normalized and normalized not in domain_map:
            domain_map[normalized] = build_domain_posture(
                normalized, resolver, selectors=list(selectors),
                max_depth=max_depth,
            )
    return {
        "tool": "dmarc-drift",
        "schema": SCHEMA_VERSION,
        "version": __version__,
        "created_at": created_at,
        "source": source,
        "domains": domain_map,
    }
