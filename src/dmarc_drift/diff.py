"""Snapshot comparison: turn two posture snapshots into named changes.

The comparison reads the normalized record fields stored in a snapshot
(DMARC tags, SPF qualifier/counts, DKIM selector state, MTA-STS/TLS-RPT
state), not the stored findings text, so a hand-edited or stale findings
list cannot change the verdict. Each change is classified as a
``regression`` (something got weaker or broke), an ``improvement``, or a
plain ``change``. Rules suppress cascades: when ``p`` weakens, the derived
``sp``/``np`` findings do not also fire, and a malformed new record yields
one finding for that component instead of one per downstream rule.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from dmarc_drift import _safe_json as safe_json
from dmarc_drift.dmarc import POLICY_RANK
from dmarc_drift.findings import SEVERITY_RANK
from dmarc_drift.spf import ALL_RANK, LOOKUP_LIMIT, VOID_LIMIT

__all__ = ["build_timeline", "diff_snapshots", "load_snapshot", "load_snapshots"]

MAX_SNAPSHOT_BYTES = 25_000_000
SUPPORTED_SCHEMA = 1


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _str(value) -> str:
    return value if isinstance(value, str) else ""


def _int(value) -> int | None:
    if isinstance(value, bool):
        return None
    return value if isinstance(value, int) else None


def _error_text(value) -> str:
    if isinstance(value, (list, tuple)):
        return "; ".join(str(item) for item in value)
    if isinstance(value, str):
        return value
    return "malformed record" if value else ""


def _change(domain, code, kind, severity, message, old, new) -> dict:
    return {
        "domain": domain,
        "code": code,
        "kind": kind,
        "severity": severity,
        "message": message,
        "old": old,
        "new": new,
    }


def _domains_of(snapshot) -> dict:
    if not isinstance(snapshot, dict):
        raise ValueError("snapshot must be a JSON object")
    domains = snapshot.get("domains")
    if not isinstance(domains, dict):
        raise ValueError("snapshot is missing a 'domains' object")
    return domains


def load_snapshot(path) -> dict:
    """Load and minimally validate a snapshot JSON file."""
    file_path = Path(path)
    try:
        size = file_path.stat().st_size
    except OSError as exc:
        raise ValueError(f"cannot read snapshot {file_path}: {exc}") from exc
    if size > MAX_SNAPSHOT_BYTES:
        raise ValueError(f"snapshot {file_path} is larger than 25 MB")
    try:
        text = file_path.read_text(encoding="utf-8", errors="replace")
    except (OSError, UnicodeError) as exc:
        raise ValueError(f"cannot read snapshot {file_path}: {exc}") from exc
    try:
        data = safe_json.loads(text)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise ValueError(f"snapshot {file_path} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(
            f"snapshot {file_path} is not a dmarc-drift snapshot: "
            "top level must be a JSON object"
        )
    schema = data.get("schema", SUPPORTED_SCHEMA)
    schema_bad = isinstance(schema, bool) or not isinstance(schema, int)
    if schema_bad or schema != SUPPORTED_SCHEMA:
        raise ValueError(
            f"snapshot {file_path} has unsupported schema {schema!r} "
            f"(this build reads schema {SUPPORTED_SCHEMA})"
        )
    _domains_of(data)
    return data


# -- field extraction (every helper tolerates wrong-typed snapshot data) ---


def _tags(record: dict) -> dict:
    return _dict(record.get("tags"))


def _ranked_policy(value) -> str | None:
    text = _str(value).strip().lower()
    return text if text in POLICY_RANK else None


def _dmarc_policy(record: dict) -> str | None:
    tagged = _ranked_policy(_tags(record).get("p"))
    if tagged is not None:
        return tagged
    return _ranked_policy(record.get("effective_policy"))


def _dmarc_effective(record: dict, tag: str, field_name: str) -> str | None:
    tagged = _ranked_policy(_tags(record).get(tag))
    if tagged is not None:
        return tagged
    stored = _ranked_policy(record.get(field_name))
    if stored is not None:
        return stored
    if tag == "sp":
        return _dmarc_policy(record)
    return _dmarc_effective(record, "sp", "effective_subdomain_policy")


def _dmarc_state(record) -> tuple[str, dict]:
    if not isinstance(record, dict):
        return "missing", {}
    if record.get("valid") is True and _dmarc_policy(record) is not None:
        return "valid", record
    return "invalid", record


def _pct(record: dict) -> int | None:
    raw = _tags(record).get("pct", 100)
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        value = raw
    elif isinstance(raw, str) and raw.isascii() and raw.isdigit():
        # Stored snapshot values are read numerically, not as wire
        # format: strip zeros before int() so a long digit string is
        # refused on value, not by the int conversion length limit.
        digits = raw.lstrip("0") or "0"
        if len(digits) > 3:
            return None
        value = int(digits)
    else:
        return None
    return value if 0 <= value <= 100 else None


def _uri_list(record: dict, tag: str) -> list[str]:
    raw = _tags(record).get(tag)
    if isinstance(raw, str):
        return [p.strip() for p in raw.split(",") if p.strip()]
    if isinstance(raw, (list, tuple)):
        return [str(p).strip() for p in raw if str(p).strip()]
    return []


def _spf_state(record) -> tuple[str, dict]:
    if not isinstance(record, dict):
        return "missing", {}
    if record.get("valid") is True:
        return "valid", record
    return "invalid", record


def _term_dicts(record: dict) -> list:
    terms = record.get("terms")
    if not isinstance(terms, (list, tuple)):
        return []
    return [_dict(term) for term in terms]


def _spf_all_qualifier(record: dict) -> str | None:
    value = record.get("all_qualifier")
    if isinstance(value, str) and value in ALL_RANK:
        return value
    for term in _term_dicts(record):
        if term.get("name") == "all" and term.get("qualifier") in ALL_RANK:
            return term["qualifier"]
    return None


def _spf_redirect(record: dict) -> str:
    value = record.get("redirect")
    if isinstance(value, str) and value.strip():
        return value.strip().lower().rstrip(".")
    for term in _term_dicts(record):
        if term.get("name") == "redirect" and term.get("is_modifier") is True:
            arg = _str(term.get("argument")).strip().lower().rstrip(".")
            if arg:
                return arg
    return ""


def _spf_complete_count(record: dict, fields: tuple[str, str],
                        complete_key: str = "complete",
                        fallback_flag: str = "lookup_count_complete") -> int | None:
    """A lookup/void count is only trusted from a complete evaluation."""
    summary = _dict(record.get("tree_summary"))
    if complete_key in summary:
        summary_complete = summary.get(complete_key) is True
    else:
        summary_complete = summary.get("complete") is True
    if summary_complete:
        count = _int(summary.get(fields[0]))
        if count is not None:
            return count
    if record.get(fallback_flag) is True:
        return _int(record.get(fields[1]))
    # Snapshots written before void completeness was tracked used the
    # lookup completeness flag for both counts.
    if complete_key == "void_complete" \
            and "void_count_complete" not in record \
            and record.get("lookup_count_complete") is True:
        return _int(record.get(fields[1]))
    return None


def _spf_count_floor(record: dict, fields: tuple[str, str]) -> int | None:
    """Counted lookups/voids regardless of completeness.

    A partial evaluation has already performed those lookups, so the
    stored count is a floor for the real total: a floor over a limit
    proves the limit is crossed even though the exact total is unknown.
    """
    summary = _dict(record.get("tree_summary"))
    count = _int(summary.get(fields[0]))
    if count is not None:
        return count
    return _int(record.get(fields[1]))


def _dkim_by_lower(posture: dict) -> dict:
    out = {}
    for key, entry in _dict(posture.get("dkim")).items():
        out[str(key).lower()] = (str(key), entry)
    return out


def _service_state(posture: dict, key: str) -> tuple[str, dict]:
    record = _dict(posture.get(key))
    if record.get("valid") is True:
        return "valid", record
    if record.get("present") is True:
        return "invalid", record
    return "absent", record


def _weakness_severity(entry: dict) -> str | None:
    if _str(entry.get("key_type")).lower() != "rsa":
        return None
    bits = _int(entry.get("key_bits"))
    if bits is None:
        return None
    if bits < 1024:
        return "HIGH"
    if bits < 2048:
        return "MEDIUM"
    return None


def _policy_drop_severity(new_policy: str) -> str:
    return "HIGH" if new_policy == "none" else "MEDIUM"


# -- per-component rules ------------------------------------------------------


def _diff_dmarc(domain: str, old_posture: dict, new_posture: dict,
                out: list[dict]) -> None:
    old_state, old = _dmarc_state(old_posture.get("dmarc"))
    new_state, new = _dmarc_state(new_posture.get("dmarc"))
    old_policy = _dmarc_policy(old)
    new_policy = _dmarc_policy(new)
    fired = False

    if old_state == "missing" and new_state == "valid":
        out.append(_change(domain, "DMARC_ADDED", "improvement", "INFO",
                           "DMARC record appeared", None, new_policy))
        return
    if old_state == "valid" and new_state == "missing":
        out.append(_change(domain, "DMARC_REMOVED", "regression", "HIGH",
                           "DMARC record was removed", old_policy, None))
        return
    if old_state == "valid" and new_state == "invalid":
        out.append(_change(domain, "DMARC_BECAME_INVALID", "regression", "HIGH",
                           "DMARC record became invalid", old_policy, None))
        return
    if old_state == "invalid" and new_state == "valid":
        out.append(_change(domain, "DMARC_BECAME_VALID", "improvement", "INFO",
                           "DMARC record became valid", None, new_policy))
        return
    if old_state != "valid":
        if _str(old.get("raw")) != _str(new.get("raw")):
            out.append(_change(domain, "DMARC_RECORD_CHANGED", "change", "INFO",
                               "DMARC record changed (still not valid)",
                               _str(old.get("raw")), _str(new.get("raw"))))
        return

    if old_policy is not None and new_policy is not None:
        if POLICY_RANK[new_policy] < POLICY_RANK[old_policy]:
            out.append(_change(
                domain, "DMARC_POLICY_DOWNGRADED", "regression",
                _policy_drop_severity(new_policy),
                f"DMARC policy weakened from p={old_policy} to p={new_policy}",
                old_policy, new_policy))
            fired = True
        elif POLICY_RANK[new_policy] > POLICY_RANK[old_policy]:
            out.append(_change(
                domain, "DMARC_POLICY_UPGRADED", "improvement", "INFO",
                f"DMARC policy strengthened from p={old_policy} to p={new_policy}",
                old_policy, new_policy))
            fired = True

    # sp/np: only when the tag is explicit somewhere, and not when the drop
    # is already explained by the p drop above (same root cause).
    chain = (
        ("sp", "effective_subdomain_policy", "DMARC_SP_DOWNGRADED",
         "DMARC_SP_UPGRADED", "subdomain policy"),
        ("np", "effective_nonexistent_subdomain_policy", "DMARC_NP_DOWNGRADED",
         "DMARC_NP_UPGRADED", "nonexistent-subdomain policy"),
    )
    chain_fired = fired
    for tag, field_name, down_code, up_code, label in chain:
        if tag not in _tags(old) and tag not in _tags(new):
            continue
        old_eff = _dmarc_effective(old, tag, field_name)
        new_eff = _dmarc_effective(new, tag, field_name)
        if old_eff is None or new_eff is None:
            continue
        if POLICY_RANK[new_eff] < POLICY_RANK[old_eff] and not chain_fired:
            out.append(_change(
                domain, down_code, "regression",
                _policy_drop_severity(new_eff),
                f"{label} weakened from {tag}={old_eff} to {tag}={new_eff}",
                old_eff, new_eff))
            fired = True
            chain_fired = True
        elif POLICY_RANK[new_eff] > POLICY_RANK[old_eff] and not chain_fired:
            out.append(_change(
                domain, up_code, "improvement", "INFO",
                f"{label} strengthened from {tag}={old_eff} to {tag}={new_eff}",
                old_eff, new_eff))
            fired = True
            chain_fired = True

    old_pct, new_pct = _pct(old), _pct(new)
    if old_pct is not None and new_pct is not None and new_pct != old_pct:
        if new_pct < old_pct:
            severity = "MEDIUM" if new_policy != "none" else "LOW"
            out.append(_change(
                domain, "DMARC_PCT_DECREASED", "regression", severity,
                f"DMARC pct dropped from {old_pct} to {new_pct}",
                old_pct, new_pct))
        else:
            out.append(_change(
                domain, "DMARC_PCT_INCREASED", "improvement", "INFO",
                f"DMARC pct raised from {old_pct} to {new_pct}",
                old_pct, new_pct))
        fired = True

    for tag, removed_code, added_code, changed_code in (
        ("rua", "DMARC_RUA_REMOVED", "DMARC_RUA_ADDED", "DMARC_RUA_CHANGED"),
        ("ruf", "DMARC_RUF_REMOVED", "DMARC_RUF_ADDED", "DMARC_RUF_CHANGED"),
    ):
        old_list, new_list = _uri_list(old, tag), _uri_list(new, tag)
        if old_list and not new_list:
            out.append(_change(
                domain, removed_code, "regression", "LOW",
                f"{tag} report address(es) removed: {', '.join(old_list)}",
                old_list, new_list))
            fired = True
        elif new_list and not old_list:
            out.append(_change(
                domain, added_code, "improvement", "INFO",
                f"{tag} report address(es) added: {', '.join(new_list)}",
                old_list, new_list))
            fired = True
        elif old_list and new_list and set(old_list) != set(new_list):
            out.append(_change(
                domain, changed_code, "change", "INFO",
                f"{tag} report address(es) changed",
                old_list, new_list))
            fired = True

    relaxed = [
        tag for tag in ("adkim", "aspf")
        if _str(_tags(old).get(tag)).lower() == "s"
        and _str(_tags(new).get(tag)).lower() != "s"
    ]
    if relaxed:
        out.append(_change(
            domain, "DMARC_ALIGNMENT_RELAXED", "change", "INFO",
            f"strict alignment dropped for: {', '.join(relaxed)}",
            "s", "r"))
        fired = True

    if not fired and _str(old.get("raw")) != _str(new.get("raw")):
        out.append(_change(domain, "DMARC_RECORD_CHANGED", "change", "INFO",
                           "DMARC record changed",
                           _str(old.get("raw")), _str(new.get("raw"))))


def _diff_spf(domain: str, old_posture: dict, new_posture: dict,
              out: list[dict]) -> None:
    old_state, old = _spf_state(old_posture.get("spf"))
    new_state, new = _spf_state(new_posture.get("spf"))
    fired = False

    if old_state == "missing" and new_state == "valid":
        out.append(_change(domain, "SPF_ADDED", "improvement", "INFO",
                           "SPF record appeared", None,
                           _spf_all_qualifier(new)))
        return
    if old_state == "valid" and new_state == "missing":
        out.append(_change(domain, "SPF_REMOVED", "regression", "HIGH",
                           "SPF record was removed",
                           _spf_all_qualifier(old), None))
        return
    if old_state == "valid" and new_state == "invalid":
        out.append(_change(domain, "SPF_BECAME_INVALID", "regression", "HIGH",
                           "SPF record became invalid",
                           _spf_all_qualifier(old), None))
        return
    if old_state == "invalid" and new_state == "valid":
        out.append(_change(domain, "SPF_BECAME_VALID", "improvement", "INFO",
                           "SPF record became valid", None,
                           _spf_all_qualifier(new)))
        return
    if old_state != "valid":
        if _str(old.get("raw")) != _str(new.get("raw")):
            out.append(_change(domain, "SPF_RECORD_CHANGED", "change", "INFO",
                               "SPF record changed (still not valid)",
                               _str(old.get("raw")), _str(new.get("raw"))))
        return

    old_redirect, new_redirect = _spf_redirect(old), _spf_redirect(new)
    if old_redirect and new_redirect and old_redirect != new_redirect:
        out.append(_change(
            domain, "SPF_REDIRECT_CHANGED", "regression", "MEDIUM",
            f"SPF redirect target changed from {old_redirect} to {new_redirect}",
            old_redirect, new_redirect))
        fired = True
    elif old_redirect and not new_redirect:
        out.append(_change(domain, "SPF_REDIRECT_REMOVED", "change", "INFO",
                           f"SPF redirect={old_redirect} removed",
                           old_redirect, None))
        fired = True
    elif new_redirect and not old_redirect:
        out.append(_change(domain, "SPF_REDIRECT_ADDED", "change", "INFO",
                           f"SPF delegated via redirect={new_redirect}",
                           None, new_redirect))
        fired = True

    if not old_redirect and not new_redirect:
        old_q, new_q = _spf_all_qualifier(old), _spf_all_qualifier(new)
        if old_q is not None and new_q is not None and new_q != old_q:
            if ALL_RANK[new_q] < ALL_RANK[old_q]:
                severity = {"+": "HIGH", "?": "MEDIUM"}.get(new_q, "LOW")
                out.append(_change(
                    domain, "SPF_ALL_DOWNGRADED", "regression", severity,
                    f"SPF closing mechanism weakened from {old_q}all to {new_q}all",
                    old_q, new_q))
            else:
                out.append(_change(
                    domain, "SPF_ALL_UPGRADED", "improvement", "INFO",
                    f"SPF closing mechanism strengthened from {old_q}all to {new_q}all",
                    old_q, new_q))
            fired = True

    old_lookups = _spf_complete_count(old, ("total_lookups", "lookup_count"))
    new_lookups = _spf_complete_count(new, ("total_lookups", "lookup_count"))
    if old_lookups is not None and new_lookups is not None and new_lookups != old_lookups:
        if old_lookups <= LOOKUP_LIMIT < new_lookups:
            out.append(_change(
                domain, "SPF_LOOKUP_LIMIT_CROSSED", "regression", "HIGH",
                f"SPF DNS lookup count crossed the 10-lookup limit: "
                f"{old_lookups} -> {new_lookups}",
                old_lookups, new_lookups))
        else:
            out.append(_change(
                domain, "SPF_LOOKUP_COUNT_CHANGED", "change", "INFO",
                f"SPF DNS lookup count changed: {old_lookups} -> {new_lookups}",
                old_lookups, new_lookups))
        fired = True
    elif old_lookups is not None and old_lookups <= LOOKUP_LIMIT:
        # New evaluation incomplete: its counted lookups are a floor, and
        # a floor over the limit still proves the crossing.
        floor = _spf_count_floor(new, ("total_lookups", "lookup_count"))
        if floor is not None and floor > LOOKUP_LIMIT:
            out.append(_change(
                domain, "SPF_LOOKUP_LIMIT_CROSSED", "regression", "HIGH",
                f"SPF DNS lookup count crossed the 10-lookup limit: "
                f"{old_lookups} -> at least {floor} (evaluation incomplete)",
                old_lookups, floor))
            fired = True

    old_voids = _spf_complete_count(
        old, ("total_voids", "void_count"),
        complete_key="void_complete", fallback_flag="void_count_complete")
    new_voids = _spf_complete_count(
        new, ("total_voids", "void_count"),
        complete_key="void_complete", fallback_flag="void_count_complete")
    if old_voids is not None and new_voids is not None and new_voids != old_voids:
        if old_voids <= VOID_LIMIT < new_voids:
            out.append(_change(
                domain, "SPF_VOID_LIMIT_CROSSED", "regression", "HIGH",
                f"SPF void lookups crossed the limit of 2: "
                f"{old_voids} -> {new_voids}",
                old_voids, new_voids))
        else:
            out.append(_change(
                domain, "SPF_VOID_COUNT_CHANGED", "change", "INFO",
                f"SPF void lookup count changed: {old_voids} -> {new_voids}",
                old_voids, new_voids))
        fired = True
    elif old_voids is not None and old_voids <= VOID_LIMIT:
        floor = _spf_count_floor(
            new, ("total_voids", "void_count"))
        if floor is not None and floor > VOID_LIMIT:
            out.append(_change(
                domain, "SPF_VOID_LIMIT_CROSSED", "regression", "HIGH",
                f"SPF void lookups crossed the limit of 2: "
                f"{old_voids} -> at least {floor} (evaluation incomplete)",
                old_voids, floor))
            fired = True

    old_cycle = _dict(old.get("tree_summary")).get("has_cycle") is True
    new_cycle = _dict(new.get("tree_summary")).get("has_cycle") is True
    if new_cycle and not old_cycle:
        paths = _dict(new.get("tree_summary")).get("cycle_paths")
        detail = "; ".join(str(p) for p in paths) if isinstance(paths, list) else ""
        out.append(_change(domain, "SPF_CYCLE_APPEARED", "regression", "HIGH",
                           f"SPF include/redirect cycle appeared: {detail}",
                           None, detail or True))
        fired = True
    elif old_cycle and not new_cycle:
        out.append(_change(domain, "SPF_CYCLE_RESOLVED", "improvement", "INFO",
                           "SPF include/redirect cycle resolved", True, None))
        fired = True

    if not fired and _str(old.get("raw")) != _str(new.get("raw")):
        out.append(_change(domain, "SPF_RECORD_CHANGED", "change", "INFO",
                           "SPF record changed",
                           _str(old.get("raw")), _str(new.get("raw"))))


def _diff_dkim(domain: str, old_posture: dict, new_posture: dict,
               out: list[dict]) -> None:
    old_map = _dkim_by_lower(old_posture)
    new_map = _dkim_by_lower(new_posture)
    for lower in sorted(set(old_map) | set(new_map)):
        old_name, old_entry = old_map.get(lower, (lower, None))
        new_name, new_entry = new_map.get(lower, (lower, None))
        label = new_name if lower in new_map else old_name
        old_entry = old_entry if isinstance(old_entry, dict) else None
        new_entry = new_entry if isinstance(new_entry, dict) else None
        # A lookup failure is stored as "error"; the selector state is then
        # unknown, so judging it would invent a removal or an addition.
        if (old_entry and _str(old_entry.get("error"))) or \
                (new_entry and _str(new_entry.get("error"))):
            continue
        old_present = bool(old_entry and old_entry.get("present") is True)
        new_present = bool(new_entry and new_entry.get("present") is True)
        old_errors = bool(old_entry) and bool(old_entry.get("errors"))
        new_errors = bool(new_entry) and bool(new_entry.get("errors"))

        if old_present and not new_present:
            out.append(_change(
                domain, "DKIM_SELECTOR_REMOVED", "regression", "MEDIUM",
                f"DKIM selector {label!r} disappeared", label, None))
            continue
        if not old_present and not new_present:
            continue
        if new_present and new_errors and not old_errors:
            out.append(_change(
                domain, "DKIM_BECAME_MALFORMED", "regression", "MEDIUM",
                f"DKIM record for selector {label!r} became malformed",
                None, _error_text(new_entry.get("errors"))))
            continue
        if not old_present and new_present:
            if new_entry.get("testing") is True:
                out.append(_change(
                    domain, "DKIM_TESTING_APPEARED", "regression", "MEDIUM",
                    f"new DKIM selector {label!r} is in testing mode (t=y)",
                    None, label))
            elif _weakness_severity(new_entry) is not None:
                out.append(_change(
                    domain, "DKIM_KEY_WEAKENED", "regression",
                    _weakness_severity(new_entry),
                    f"new DKIM selector {label!r} uses a weak RSA key "
                    f"({new_entry.get('key_bits')} bits)",
                    None, new_entry.get("key_bits")))
            else:
                out.append(_change(
                    domain, "DKIM_SELECTOR_ADDED", "improvement", "INFO",
                    f"DKIM selector {label!r} appeared", None, label))
            continue
        if new_errors or old_errors:
            if _str(old_entry.get("raw")) != _str(new_entry.get("raw")):
                out.append(_change(
                    domain, "DKIM_RECORD_CHANGED", "change", "INFO",
                    f"DKIM record for selector {label!r} changed "
                    "(selector already malformed on one side)",
                    _str(old_entry.get("raw")), _str(new_entry.get("raw"))))
            continue

        fired = False
        if new_entry.get("testing") is True and old_entry.get("testing") is not True:
            out.append(_change(
                domain, "DKIM_TESTING_APPEARED", "regression", "MEDIUM",
                f"DKIM selector {label!r} entered testing mode (t=y)",
                None, label))
            fired = True
        elif old_entry.get("testing") is True and new_entry.get("testing") is not True:
            out.append(_change(
                domain, "DKIM_TESTING_REMOVED", "improvement", "INFO",
                f"DKIM selector {label!r} left testing mode", label, None))
            fired = True

        old_type = _str(old_entry.get("key_type")).lower()
        new_type = _str(new_entry.get("key_type")).lower()
        bits_fired = False
        if old_type and new_type and old_type != new_type:
            out.append(_change(
                domain, "DKIM_KEY_TYPE_CHANGED", "change", "INFO",
                f"DKIM selector {label!r} key type changed "
                f"{old_type} -> {new_type}",
                old_type, new_type))
            fired = True
            bits_fired = True
        elif old_type == new_type == "rsa":
            old_bits, new_bits = _int(old_entry.get("key_bits")), \
                _int(new_entry.get("key_bits"))
            if old_bits is not None and new_bits is not None and new_bits < old_bits:
                severity = "HIGH" if new_bits < 1024 else (
                    "MEDIUM" if new_bits < 2048 else "LOW")
                out.append(_change(
                    domain, "DKIM_KEY_WEAKENED", "regression", severity,
                    f"DKIM RSA key for {label!r} shrank "
                    f"{old_bits} -> {new_bits} bits",
                    old_bits, new_bits))
                fired = True
                bits_fired = True
            elif old_bits is not None and new_bits is not None and new_bits > old_bits:
                out.append(_change(
                    domain, "DKIM_KEY_STRENGTHENED", "improvement", "INFO",
                    f"DKIM RSA key for {label!r} grew "
                    f"{old_bits} -> {new_bits} bits",
                    old_bits, new_bits))
                fired = True
                bits_fired = True

        if new_entry.get("empty_key") is True and old_entry.get("empty_key") is not True:
            out.append(_change(
                domain, "DKIM_KEY_REVOKED", "change", "INFO",
                f"DKIM selector {label!r} key was revoked (empty p=)",
                label, "empty"))
            fired = True
        elif old_entry.get("empty_key") is True and new_entry.get("empty_key") is not True:
            out.append(_change(
                domain, "DKIM_KEY_REPUBLISHED", "improvement", "INFO",
                f"DKIM selector {label!r} key was republished", "empty", label))
            fired = True

        old_p = "".join(_str(_tags(old_entry).get("p")).split())
        new_p = "".join(_str(_tags(new_entry).get("p")).split())
        if old_p and new_p and old_p != new_p and not bits_fired:
            out.append(_change(
                domain, "DKIM_KEY_ROTATED", "change", "INFO",
                f"DKIM key material for selector {label!r} changed (rotation)",
                "old key", "new key"))
            fired = True

        if not fired and _str(old_entry.get("raw")) != _str(new_entry.get("raw")):
            out.append(_change(
                domain, "DKIM_RECORD_CHANGED", "change", "INFO",
                f"DKIM record for selector {label!r} changed",
                _str(old_entry.get("raw")), _str(new_entry.get("raw"))))


def _diff_service(domain: str, old_posture: dict, new_posture: dict,
                  key: str, prefix: str, removed_severity: str,
                  label: str, out: list[dict]) -> None:
    old_state, old = _service_state(old_posture, key)
    new_state, new = _service_state(new_posture, key)
    if old_state == "valid" and new_state == "absent":
        out.append(_change(domain, f"{prefix}_REMOVED", "regression",
                           removed_severity, f"{label} record was removed",
                           _str(old.get("raw")) or True, None))
    elif old_state == "valid" and new_state == "invalid":
        out.append(_change(domain, f"{prefix}_BECAME_INVALID", "regression",
                           "MEDIUM" if prefix == "MTA_STS" else "LOW",
                           f"{label} record became malformed",
                           _str(old.get("raw")), _str(new.get("raw"))))
    elif new_state == "valid" and old_state == "absent":
        out.append(_change(domain, f"{prefix}_ADDED", "improvement", "INFO",
                           f"{label} record appeared", None,
                           _str(new.get("raw"))))
    elif new_state == "valid" and old_state == "invalid":
        out.append(_change(domain, f"{prefix}_BECAME_VALID", "improvement",
                           "INFO", f"{label} record became valid",
                           _str(old.get("raw")), _str(new.get("raw"))))
    elif old_state == "invalid" and new_state == "absent":
        out.append(_change(domain, f"{prefix}_INVALID_REMOVED", "improvement",
                           "INFO", f"malformed {label} record was removed",
                           _str(old.get("raw")), None))
    elif old_state == "invalid" and new_state == "invalid" \
            and _str(old.get("raw")) != _str(new.get("raw")):
        out.append(_change(domain, f"{prefix}_RECORD_CHANGED", "change", "INFO",
                           f"{label} record changed (still malformed)",
                           _str(old.get("raw")), _str(new.get("raw"))))


def diff_snapshots(old: dict, new: dict) -> dict:
    """Compare two snapshot dicts and return classified changes."""
    old_domains = _domains_of(old)
    new_domains = _domains_of(new)
    changes: list[dict] = []
    added = sorted(set(new_domains) - set(old_domains), key=str)
    removed = sorted(set(old_domains) - set(new_domains), key=str)
    for domain in added:
        changes.append(_change(domain, "DOMAIN_ADDED", "change", "INFO",
                               "domain entered the snapshot", None, domain))
    for domain in removed:
        changes.append(_change(domain, "DOMAIN_REMOVED", "change", "INFO",
                               "domain left the snapshot", domain, None))
    for domain in sorted(set(old_domains) & set(new_domains), key=str):
        old_posture = _dict(old_domains[domain])
        new_posture = _dict(new_domains[domain])
        _diff_dmarc(domain, old_posture, new_posture, changes)
        _diff_spf(domain, old_posture, new_posture, changes)
        _diff_dkim(domain, old_posture, new_posture, changes)
        _diff_service(domain, old_posture, new_posture, "mtasts", "MTA_STS",
                      "MEDIUM", "MTA-STS", changes)
        _diff_service(domain, old_posture, new_posture, "tlsrpt", "TLS_RPT",
                      "LOW", "TLS-RPT", changes)

    regressions = [c for c in changes if c["kind"] == "regression"]
    highest = None
    if regressions:
        highest = max((c["severity"] for c in regressions),
                      key=lambda s: SEVERITY_RANK.get(s, -1))
    summary = {
        "regressions": len(regressions),
        "improvements": sum(1 for c in changes if c["kind"] == "improvement"),
        "changes": sum(1 for c in changes if c["kind"] == "change"),
        "highest_regression_severity": highest,
    }
    return {
        "domains_added": added,
        "domains_removed": removed,
        "changes": changes,
        "summary": summary,
    }


def _snapshot_stamp(data: dict, path) -> tuple:
    """Sort key for one snapshot: created_at when parseable, else filename."""
    raw = data.get("created_at")
    stamp = None
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
        except ValueError:
            parsed = None
        if parsed is not None:
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=UTC)
            stamp = parsed
    label = str(raw) if isinstance(raw, str) and raw.strip() else Path(path).name
    try:
        stamp_value = stamp.timestamp() if stamp else 0.0
    except (OverflowError, OSError, ValueError):
        epoch = datetime(1970, 1, 1, tzinfo=UTC)
        stamp_value = (stamp - epoch).total_seconds() if stamp else 0.0
    return (stamp_value, Path(path).name, label)


def load_snapshots(directory) -> list:
    """Load every ``*.json`` snapshot in a directory, oldest first.

    Returns ``[(path, data), ...]``. A file that is not a readable
    snapshot raises ``ValueError`` naming the file, so a stray JSON file
    cannot silently drop a month out of the timeline.
    """
    folder = Path(directory)
    if not folder.is_dir():
        raise ValueError(f"snapshot directory not found: {folder}")
    paths = sorted(
        (p for p in folder.iterdir() if p.is_file() and p.suffix.lower() == ".json"),
        key=lambda p: p.name,
    )
    if not paths:
        raise ValueError(f"no .json snapshot files in {folder}")
    loaded = []
    for path in paths:
        try:
            data = load_snapshot(path)
        except ValueError as exc:
            raise ValueError(f"{path.name}: {exc}") from exc
        loaded.append((path, data))
    loaded.sort(key=lambda item: _snapshot_stamp(item[1], item[0]))
    return loaded


def build_timeline(loaded) -> dict:
    """First-seen regressions across an oldest-first snapshot sequence.

    Each consecutive pair is diffed with the same rules as ``diff``; a
    regression therefore appears in exactly the snapshot where the
    weakening first shows up. ``first_seen`` keeps the earliest event per
    domain and rule code.
    """
    entries = []
    for path, data in loaded:
        created = data.get("created_at") if isinstance(data, dict) else None
        entries.append({
            "file": Path(path).name,
            "created_at": created if isinstance(created, str) and created else None,
        })
    events = []
    for index in range(1, len(loaded)):
        old_path, old = loaded[index - 1]
        new_path, new = loaded[index]
        result = diff_snapshots(old, new)
        for change in result["changes"]:
            if change["kind"] != "regression":
                continue
            events.append({
                "domain": change["domain"],
                "code": change["code"],
                "severity": change["severity"],
                "message": change["message"],
                "first_seen": entries[index]["created_at"] or entries[index]["file"],
                "file": Path(new_path).name,
                "previous_file": Path(old_path).name,
                "previous": entries[index - 1]["created_at"]
                or entries[index - 1]["file"],
                "old": change.get("old"),
                "new": change.get("new"),
            })
    first_seen = []
    seen = set()
    for event in events:
        key = (event["domain"], event["code"])
        if key not in seen:
            seen.add(key)
            first_seen.append(event)
    highest = None
    if events:
        highest = max((e["severity"] for e in events),
                      key=lambda s: SEVERITY_RANK.get(s, -1))
    return {
        "snapshots": entries,
        "events": events,
        "first_seen": first_seen,
        "summary": {
            "snapshots": len(entries),
            "regressions": len(events),
            "first_seen_regressions": len(first_seen),
            "highest_regression_severity": highest,
        },
    }
