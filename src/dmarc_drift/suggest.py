"""Suggested corrected TXT records for an audited posture.

Suggestions are built only from values already parsed in the posture (plus
the documented DMARC/SPF templates for a missing record), so every line a
user is handed is a record they can paste after checking it. Findings that
need data this tool does not have (a new DKIM key, a sender inventory for a
flattened SPF record) produce no suggestion rather than an invented one.
"""

from __future__ import annotations

import re

from dmarc_drift.dmarc import POLICY_RANK

_MAILTO_RE = re.compile(r"^mailto:[^@\s,]+@[^@\s,]+$", re.IGNORECASE)

_DMARC_ORDER = ("p", "sp", "np", "adkim", "aspf", "fo", "rf", "ri", "pct", "rua", "ruf")


def _finding_codes(posture: dict) -> set:
    findings = posture.get("findings")
    if not isinstance(findings, (list, tuple)):
        return set()
    return {
        f.get("code")
        for f in findings
        if isinstance(f, dict) and isinstance(f.get("code"), str)
    }


def _entry(domain, name, record, fixes, note=None):
    entry = {
        "domain": domain,
        "name": name,
        "type": "TXT",
        "record": record,
        "fixes": list(fixes),
    }
    if note:
        entry["note"] = note
    return entry


def _valid_uris(value: str) -> list:
    return [
        part.strip()
        for part in str(value).split(",")
        if part.strip() and _MAILTO_RE.match(part.strip())
    ]


def _suggest_dmarc(domain: str, posture: dict, codes: set):
    dmarc = posture.get("dmarc")
    name = f"_dmarc.{domain}"
    if not isinstance(dmarc, dict):
        if "DMARC_MISSING" in codes:
            return _entry(
                domain, name,
                f"v=DMARC1; p=none; rua=mailto:dmarc@{domain}",
                ["DMARC_MISSING"],
                "Starting point only: publish at p=none, review the rua "
                "reports, then raise p to quarantine and reject. Replace "
                "the rua mailbox with one that is actually read.",
            )
        return None
    if dmarc.get("valid") is not True or "tags" not in dmarc:
        return None  # malformed/multiple: no record can be derived safely

    raw_tags = dmarc.get("tags")
    tags = dict(raw_tags) if isinstance(raw_tags, dict) else {}
    fixes: list[str] = []
    notes: list[str] = []

    policy = str(tags.get("p", "")).lower()
    if policy in ("none", "quarantine"):
        code = "DMARC_POLICY_NONE" if policy == "none" else "DMARC_POLICY_QUARANTINE"
        if code in codes:
            fixes.append(code)
        tags["p"] = "reject"
        policy = "reject"
        notes.append(
            "Apply p=reject only after rua reports show legitimate senders "
            "aligning; the suggested record keeps every other tag as published."
        )

    pct = tags.get("pct", 100)
    if isinstance(pct, int) and not isinstance(pct, bool) and pct < 100:
        if "DMARC_PCT_PARTIAL" in codes:
            fixes.append("DMARC_PCT_PARTIAL")
        tags["pct"] = 100

    for tag, code in (("sp", "DMARC_SP_WEAKER"), ("np", "DMARC_NP_WEAKER")):
        value = tags.get(tag)
        if isinstance(value, str) and value.lower() in POLICY_RANK:
            target = tags.get("p", policy)
            if tag == "np":
                target = tags.get("sp", target)
            if POLICY_RANK[value.lower()] < POLICY_RANK.get(str(target), 0):
                if code in codes:
                    fixes.append(code)
                tags[tag] = str(target).lower()

    for tag, removed_code in (("rua", "DMARC_RUA_MISSING"),):
        raw = tags.get(tag)
        uris = _valid_uris(raw) if isinstance(raw, str) else []
        listed = [p.strip() for p in str(raw).split(",") if p.strip()] if raw else []
        if listed and len(uris) < len(listed):
            if "DMARC_BAD_REPORT_URI" in codes:
                fixes.append("DMARC_BAD_REPORT_URI")
            notes.append(f"Bad {tag} entries were dropped; check the mailbox list.")
        if uris:
            tags[tag] = ", ".join(uris)
        else:
            tags.pop(tag, None)
            if tag == "rua" and removed_code in codes:
                fixes.append(removed_code)
                tags["rua"] = f"mailto:dmarc@{domain}"
                notes.append(
                    "rua mailbox added as a placeholder: use a mailbox "
                    "that is actually read for DMARC reports."
                )

    if "ruf" in tags:
        raw = tags.get("ruf")
        uris = _valid_uris(raw) if isinstance(raw, str) else []
        listed = [p.strip() for p in str(raw).split(",") if p.strip()] if raw else []
        if listed and len(uris) < len(listed):
            if "DMARC_BAD_REPORT_URI" in codes and "DMARC_BAD_REPORT_URI" not in fixes:
                fixes.append("DMARC_BAD_REPORT_URI")
            notes.append("Bad ruf entries were dropped; check the mailbox list.")
        if uris:
            tags["ruf"] = ", ".join(uris)
        else:
            tags.pop("ruf", None)

    unknown = [k for k in tags if k != "v" and k not in _DMARC_ORDER]
    if unknown:
        if "DMARC_UNKNOWN_TAG" in codes:
            fixes.append("DMARC_UNKNOWN_TAG")
        notes.append(
            f"Unknown tag(s) dropped: {', '.join(sorted(str(k) for k in unknown))}."
        )
        for key in unknown:
            tags.pop(key, None)

    if not fixes:
        return None
    parts = ["v=DMARC1"]
    for key in _DMARC_ORDER:
        if key in tags:
            parts.append(f"{key}={tags[key]}")
    return _entry(domain, name, "; ".join(parts), fixes, " ".join(notes) or None)


def _suggest_spf(domain: str, posture: dict, codes: set):
    spf = posture.get("spf")
    if not isinstance(spf, dict):
        if "SPF_MISSING" in codes:
            return _entry(
                domain, domain, "v=spf1 -all", ["SPF_MISSING"],
                "Only correct if this domain sends no mail. If it does, "
                "list the sending hosts/processors first and keep -all last.",
            )
        return None
    if spf.get("valid") is not True or "terms" not in spf:
        return None
    if spf.get("redirect"):
        return None  # mechanisms here are ignored; nothing safe to rewrite

    raw_terms = spf.get("terms")
    if not isinstance(raw_terms, (list, tuple)):
        raw_terms = []
    terms = [t for t in raw_terms if isinstance(t, dict)]
    fixes: list[str] = []
    notes: list[str] = []
    out: list[str] = []
    saw_all = False
    last_mechanism = -1

    for term in terms:
        raw = term.get("raw") or ""
        if not isinstance(raw, str):
            raw = str(raw)
        if term.get("is_modifier"):
            suffix = raw
        else:
            last_mechanism = len(out)
        if term.get("name") == "all":
            saw_all = True
            qualifier = term.get("qualifier") or "+"
            if qualifier not in ("+", "-", "~", "?"):
                qualifier = "+"
            if qualifier != "-":
                code = {
                    "+": "SPF_ALL_PASS",
                    "?": "SPF_ALL_NEUTRAL",
                    "~": "SPF_ALL_SOFTFAIL",
                }.get(qualifier)
                if code in codes:
                    fixes.append(code)
                notes.append(
                    "Closing mechanism set to -all; switch to ~all first "
                    "while sender inventory is unfinished."
                )
                raw = "-all"
            suffix = raw
        elif term.get("name") == "ptr":
            if "SPF_PTR" in codes:
                fixes.append("SPF_PTR")
            notes.append(
                "ptr mechanism removed: replace it with explicit ip4/ip6 "
                "ranges for the hosts that relied on reverse DNS."
            )
            continue
        else:
            suffix = raw
        out.append(suffix)

    if not saw_all:
        if "SPF_NO_ALL" in codes:
            fixes.append("SPF_NO_ALL")
        notes.append("Closing -all appended after the last mechanism.")
        insert_at = last_mechanism + 1 if last_mechanism >= 0 else len(out)
        out.insert(insert_at, "-all")

    if not fixes:
        return None
    record = "v=spf1" + (" " + " ".join(out) if out else "")
    return _entry(domain, domain, record, fixes, " ".join(notes) or None)


def _suggest_dkim(domain: str, posture: dict, codes: set):
    out = []
    dkim = posture.get("dkim")
    if not isinstance(dkim, dict):
        return out
    for selector, entry in dkim.items():
        if not isinstance(entry, dict) or entry.get("testing") is not True:
            continue
        if "DKIM_TESTING_MODE" not in codes:
            continue
        raw_tags = entry.get("tags")
        tags = dict(raw_tags) if isinstance(raw_tags, dict) else {}
        flags = [f.strip() for f in str(tags.get("t", "")).split(":") if f.strip()]
        flags = [f for f in flags if f.lower() != "y"]
        if flags:
            tags["t"] = ":".join(flags)
        else:
            tags.pop("t", None)
        if not tags:
            continue
        parts = [f"{key}={value}" for key, value in tags.items()]
        out.append(_entry(
            domain,
            f"{selector}._domainkey.{domain}",
            "; ".join(parts),
            ["DKIM_TESTING_MODE"],
            "Removes t=y only; the published key material is unchanged.",
        ))
    return out


def _suggest_services(domain: str, posture: dict, codes: set):
    out = []
    mtasts = posture.get("mtasts")
    if not isinstance(mtasts, dict):
        mtasts = {}
    if mtasts.get("present") and mtasts.get("valid") is not True \
            and "MTA_STS_MALFORMED" in codes:
        out.append(_entry(
            domain, f"_mta-sts.{domain}", "v=STSv1; id=change-this-id",
            ["MTA_STS_MALFORMED"],
            "Replace id with a unique value (for example the date of the "
            "change) whenever the policy changes.",
        ))
    tlsrpt = posture.get("tlsrpt")
    if not isinstance(tlsrpt, dict):
        tlsrpt = {}
    if tlsrpt.get("present") and tlsrpt.get("valid") is not True \
            and "TLS_RPT_MALFORMED" in codes:
        out.append(_entry(
            domain, f"_smtp._tls.{domain}",
            f"v=TLSRPTv1; rua=mailto:tlsrpt@{domain}",
            ["TLS_RPT_MALFORMED"],
            "Replace the rua mailbox with one that is actually read.",
        ))
    return out


def suggested_records(posture: dict) -> list:
    """Suggested TXT records for one domain posture, cheapest fix first."""
    if not isinstance(posture, dict):
        return []
    domain = str(posture.get("domain") or "")
    codes = _finding_codes(posture)
    out = []
    for entry in (
        _suggest_dmarc(domain, posture, codes),
        _suggest_spf(domain, posture, codes),
    ):
        if entry:
            out.append(entry)
    out.extend(_suggest_dkim(domain, posture, codes))
    out.extend(_suggest_services(domain, posture, codes))
    return out
