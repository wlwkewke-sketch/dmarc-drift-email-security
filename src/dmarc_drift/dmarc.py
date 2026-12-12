"""DMARC (RFC 7489) record parser and policy checks.

Tag handling follows RFC 7489 section 6.3/6.4: ``v`` must be first and
``DMARC1``, ``p`` is required, unknown tags are tolerated by receivers but
reported here, and a duplicated tag makes the record invalid. ``np`` (the
nonexistent-subdomain policy) is defined by RFC 9091, the DMARC extension
for public suffix domains, and is a recognized optional tag here.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from dmarc_drift.findings import Finding

KNOWN_TAGS = {
    "v",
    "p",
    "sp",
    "pct",
    "rua",
    "ruf",
    "adkim",
    "aspf",
    "fo",
    "rf",
    "ri",
    "np",
}
POLICIES = ("none", "quarantine", "reject")
POLICY_RANK = {"none": 0, "quarantine": 1, "reject": 2}

_MAILTO_RE = re.compile(r"^mailto:[^@\s,]+@[^@\s,]+$", re.IGNORECASE)


@dataclass
class DmarcRecord:
    raw: str
    tags: dict = field(default_factory=dict)
    errors: list = field(default_factory=list)  # fatal: record unusable
    warnings: list = field(default_factory=list)  # non-fatal observations

    @property
    def valid(self) -> bool:
        return not self.errors

    @property
    def policy(self) -> str:
        return self.tags.get("p", "")

    @property
    def subdomain_policy(self) -> str:
        """Explicit ``sp`` if set, else the effective policy (RFC 7489 6.3)."""
        return self.tags.get("sp") or self.policy

    @property
    def nonexistent_subdomain_policy(self) -> str:
        """Explicit ``np`` (RFC 9091) if set, else the ``sp`` policy."""
        return self.tags.get("np") or self.subdomain_policy

    @property
    def pct(self) -> int:
        return self.tags.get("pct", 100)

    @property
    def rua(self) -> list:
        raw = self.tags.get("rua", "")
        return [part.strip() for part in raw.split(",") if part.strip()]

    @property
    def ruf(self) -> list:
        raw = self.tags.get("ruf", "")
        return [part.strip() for part in raw.split(",") if part.strip()]

    def to_dict(self) -> dict:
        return {
            "raw": self.raw,
            "tags": dict(self.tags),
            "errors": list(self.errors),
            "warnings": list(self.warnings),
            "valid": self.valid,
            "effective_policy": self.policy,
            "effective_subdomain_policy": self.subdomain_policy,
            "effective_nonexistent_subdomain_policy": (
                self.nonexistent_subdomain_policy
            ),
            "bimi_dmarc_ready": bool(
                self.valid and self.policy in ("quarantine", "reject") and self.pct == 100
            ),
        }


def _digits_value(value: str, max_length: int) -> int | None:
    # RFC 7489 bounds pct to 1*3DIGIT and ri to 1*10DIGIT, so reject on
    # total length first (leading zeros count) and only then convert the
    # short string that remains; int() never sees an unbounded input.
    if len(value) > max_length:
        return None
    return int(value)


def _parse_mailto_list(value: str) -> tuple[list, list]:
    uris = [part.strip() for part in value.split(",") if part.strip()]
    bad = [uri for uri in uris if not _MAILTO_RE.match(uri)]
    return uris, bad


def parse_dmarc_record(raw: str) -> DmarcRecord:
    """Parse one DMARC TXT string into tags plus fatal/non-fatal problems."""
    if not isinstance(raw, str):
        record = DmarcRecord(raw="")
        record.errors.append("record is not text")
        return record
    record = DmarcRecord(raw=raw.strip())
    if not raw.strip():
        record.errors.append("empty record")
        return record

    pairs: list[tuple[str, str]] = []
    for chunk in raw.split(";"):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "=" not in chunk:
            record.errors.append(f"tag without '=': {chunk!r}")
            continue
        name, value = chunk.split("=", 1)
        pairs.append((name.strip().lower(), value.strip()))

    if not pairs:
        record.errors.append("no tags found")
        return record

    seen: set[str] = set()
    for name, value in pairs:
        if not name:
            record.errors.append("tag with empty name")
            continue
        if name in seen:
            record.errors.append(f"duplicate tag {name!r}")
        seen.add(name)
        if name not in record.tags:
            record.tags[name] = value

    if pairs[0][0] != "v":
        record.errors.append("first tag is not 'v'")
    elif record.tags.get("v", "").lower() != "dmarc1":
        record.errors.append(f"v tag is not DMARC1: {record.tags.get('v')!r}")

    if "p" not in record.tags:
        record.errors.append("required tag 'p' is missing")
    else:
        for tagname in ("p", "sp", "np"):
            value = record.tags.get(tagname)
            if value is not None and value.lower() not in POLICIES:
                record.errors.append(
                    f"tag {tagname!r} has invalid disposition {value!r}"
                )
            elif value is not None:
                record.tags[tagname] = value.lower()

    pct_raw = record.tags.get("pct")
    if pct_raw is not None:
        if not (pct_raw.isascii() and pct_raw.isdigit()):
            record.errors.append(f"pct is not an integer: {pct_raw!r}")
        else:
            pct_value = _digits_value(pct_raw, 3)
            if pct_value is None or not 0 <= pct_value <= 100:
                record.errors.append(
                    f"pct must be 1-3 digits between 0 and 100: {pct_raw!r}")
            else:
                record.tags["pct"] = pct_value

    for tagname in ("adkim", "aspf"):
        value = record.tags.get(tagname)
        if value is not None:
            if value.lower() not in ("r", "s"):
                record.errors.append(
                    f"tag {tagname!r} must be 'r' or 's', got {value!r}"
                )
            else:
                record.tags[tagname] = value.lower()

    fo = record.tags.get("fo")
    if fo is not None and fo.lower() not in ("0", "1", "d", "s"):
        record.errors.append(f"tag 'fo' must be 0, 1, d or s, got {fo!r}")
    elif fo is not None:
        record.tags["fo"] = fo.lower()

    rf = record.tags.get("rf")
    if rf is not None:
        tokens = [token.strip().lower() for token in rf.split(":")]
        if not tokens or any(token not in ("afrf", "iodef") for token in tokens):
            record.errors.append(
                f"tag 'rf' must use afrf/iodef formats, got {rf!r}"
            )
        else:
            record.tags["rf"] = ":".join(tokens)

    ri_raw = record.tags.get("ri")
    if ri_raw is not None:
        if ri_raw.isascii() and ri_raw.isdigit():
            # RFC 7489: ri is 1*10DIGIT, an unsigned 32-bit integer.
            ri_value = _digits_value(ri_raw, 10)
            if ri_value is None or ri_value > 4294967295:
                record.errors.append(
                    f"ri must be an unsigned 32-bit integer: {ri_raw!r}")
            else:
                record.tags["ri"] = ri_value
        elif ri_raw.isascii() and ri_raw[1:].isdigit() and ri_raw.startswith("-"):
            record.errors.append(f"ri must not be negative: {ri_raw!r}")
        else:
            record.errors.append(f"ri is not an integer: {ri_raw!r}")

    for tagname in ("rua", "ruf"):
        value = record.tags.get(tagname)
        if value:
            _, bad = _parse_mailto_list(value)
            for uri in bad:
                record.warnings.append(
                    f"tag {tagname!r} entry is not a mailto URI: {uri!r}"
                )

    for name in record.tags:
        if name not in KNOWN_TAGS:
            record.warnings.append(f"unknown tag {name!r}")

    return record


def is_dmarc_record(text: str) -> bool:
    """True when a TXT string starts (after whitespace) with a DMARC ``v`` tag."""
    if not isinstance(text, str):
        return False
    stripped = text.strip()
    return bool(re.match(r"v\s*=\s*DMARC1\b", stripped, re.IGNORECASE))


def audit_dmarc(domain: str, records: list, apex_texts: list,
                dmarc_unknown: bool = False, apex_unknown: bool = False) -> list:
    """Findings for one domain's DMARC state.

    ``records`` are TXT strings at ``_dmarc.<domain>``; ``apex_texts`` are
    TXT strings at the apex (used to catch a record published at the wrong
    name). A malformed record yields exactly one finding and the remaining
    DMARC rules are skipped for that domain. ``dmarc_unknown`` /
    ``apex_unknown`` say the lookup itself failed, so absence of data must
    not be reported as a missing record.
    """
    findings: list[Finding] = []
    records = records or []
    apex_texts = apex_texts or []

    stray = [] if apex_unknown else [t for t in apex_texts if is_dmarc_record(t)]
    if stray:
        findings.append(
            Finding(
                domain,
                "DMARC_WRONG_NAME",
                "MEDIUM",
                "DMARC record published at the apex, not _dmarc",
                "Receivers only look for DMARC at _dmarc.<domain>; a record at "
                "the apex is ignored, so the domain has no DMARC policy in effect.",
                f"apex TXT: {stray[0]}",
                f"Move the record to _dmarc.{domain}.",
            )
        )

    if dmarc_unknown:
        return findings

    dmarc_texts = [text for text in records if is_dmarc_record(text)]
    if not dmarc_texts:
        if stray:
            # DMARC_WRONG_NAME above is the root cause; a second
            # missing/malformed finding for the same mistake is noise.
            return findings
        if records:
            findings.append(
                Finding(
                    domain,
                    "DMARC_MALFORMED",
                    "HIGH",
                    "TXT at _dmarc has no DMARC v=DMARC1 record",
                    "Receivers will not find a usable DMARC policy here, so "
                    "spoofed mail from this domain is not rejected or "
                    "quarantined on DMARC grounds.",
                    "_dmarc TXT: " + " | ".join(str(t) for t in records),
                    f"Publish a record such as 'v=DMARC1; p=reject; rua=mailto:...' "
                    f"at _dmarc.{domain}.",
                )
            )
        else:
            findings.append(
                Finding(
                    domain,
                    "DMARC_MISSING",
                    "HIGH",
                    "No DMARC record",
                    "Without DMARC, receivers have no policy statement from "
                    "the domain for "
                    "failed SPF/DKIM alignment to act on, so lookalike mail "
                    "displaying this domain is largely left to other filters.",
                    f"no TXT record at _dmarc.{domain}",
                    "Publish v=DMARC1; p=none with rua reporting first, then move "
                    "to quarantine/reject once legitimate senders align.",
                )
            )
        return findings

    if len(dmarc_texts) > 1:
        findings.append(
            Finding(
                domain,
                "DMARC_MULTIPLE",
                "HIGH",
                "Multiple DMARC records at _dmarc",
                "RFC 7489 allows exactly one DMARC record. Receivers that see "
                "several treat the policy as invalid (permerror) and apply no "
                "DMARC action.",
                f"{len(dmarc_texts)} DMARC records: " + " | ".join(dmarc_texts),
                "Publish exactly one TXT record at _dmarc.<domain>.",
            )
        )
        return findings

    record = parse_dmarc_record(dmarc_texts[0])
    if not record.valid:
        findings.append(
            Finding(
                domain,
                "DMARC_MALFORMED",
                "HIGH",
                "DMARC record is malformed",
                "A malformed DMARC record is discarded by receivers, which "
                "removes the domain's spoofing policy until it is fixed.",
                "; ".join(record.errors) + f" (record: {record.raw})",
                "Fix the record so v=DMARC1 is first and p, pct, adkim/aspf, "
                "fo and ri values are well formed, then redeploy.",
            )
        )
        return findings

    # One finding per warning kind, listing every occurrence. Emitting one
    # finding per bad tag would flood the report on a messy record.
    bad_uri = [w for w in record.warnings if "is not a mailto URI" in w]
    unknown = [w for w in record.warnings if "is not a mailto URI" not in w]
    if bad_uri:
        findings.append(
            Finding(
                domain,
                "DMARC_BAD_REPORT_URI",
                "MEDIUM",
                "DMARC report address is not a mailto URI",
                "Receivers skip report addresses that are not mailto URIs, "
                "so those reports never arrive.",
                "; ".join(bad_uri) + f" (record: {record.raw})",
                "Correct rua/ruf to mailto: URIs.",
            )
        )
    if unknown:
        findings.append(
            Finding(
                domain,
                "DMARC_UNKNOWN_TAG",
                "LOW",
                "DMARC record has unknown tag(s)",
                "Receivers ignore tags they do not understand; unknown tags "
                "usually mean a typo in a tag that does take effect.",
                "; ".join(unknown) + f" (record: {record.raw})",
                "Remove unknown tags or fix the spelling of the intended tag.",
            )
        )

    policy = record.policy
    if policy == "none":
        findings.append(
            Finding(
                domain,
                "DMARC_POLICY_NONE",
                "MEDIUM",
                "DMARC policy is p=none (monitoring only)",
                "p=none asks receivers to report but take no action, so "
                "spoofed/envelope-aligned-failing mail from this domain is "
                "still delivered.",
                record.raw,
                "Once SPF and DKIM alignment is confirmed from rua reports, "
                "move to p=quarantine and then p=reject.",
            )
        )
    elif policy == "quarantine":
        findings.append(
            Finding(
                domain,
                "DMARC_POLICY_QUARANTINE",
                "LOW",
                "DMARC policy is p=quarantine",
                "Quarantined mail lands in junk rather than being rejected; "
                "some receivers still deliver it to an inbox folder.",
                record.raw,
                "Prefer p=reject once alignment rates are clean.",
            )
        )

    if record.pct < 100:
        severity = "MEDIUM" if policy != "none" else "LOW"
        findings.append(
            Finding(
                domain,
                "DMARC_PCT_PARTIAL",
                severity,
                f"DMARC pct={record.pct} samples only part of the traffic",
                "The stated policy is applied to pct percent of failing mail; "
                "the rest escapes enforcement even at p=reject.",
                record.raw,
                "Raise pct to 100 once the sampled reports look clean.",
            )
        )

    sp = record.tags.get("sp")
    if sp is None:
        # sp defaults to p, so nothing to flag.
        pass
    elif POLICY_RANK[sp] < POLICY_RANK[policy]:
        findings.append(
            Finding(
                domain,
                "DMARC_SP_WEAKER",
                "MEDIUM",
                f"Subdomain policy sp={sp} is weaker than p={policy}",
                "Mail claiming a subdomain of this domain gets the weaker sp "
                "treatment, leaving subdomains spoofable while the apex looks "
                "protected.",
                record.raw,
                "Set sp to the same disposition as p, or remove sp so it inherits p.",
            )
        )

    np_tag = record.tags.get("np")
    if np_tag is not None and POLICY_RANK[np_tag] < POLICY_RANK[record.subdomain_policy]:
        findings.append(
            Finding(
                domain,
                "DMARC_NP_WEAKER",
                "MEDIUM",
                f"Nonexistent-subdomain policy np={np_tag} is weaker than sp",
                "The np tag (RFC 9091) governs mail from subdomains that do not exist; a "
                "weaker np lets invented-subdomain spoofs through at the "
                "weaker disposition.",
                record.raw,
                "Set np to match sp (or omit np so it inherits sp).",
            )
        )

    if not record.rua:
        findings.append(
            Finding(
                domain,
                "DMARC_RUA_MISSING",
                "LOW",
                "No rua aggregate-report address",
                "Without rua the domain receives no aggregate DMARC "
                "reports, so alignment regressions and spoofing sources stay "
                "invisible.",
                record.raw,
                "Add rua=mailto:<mailbox that reads DMARC reports>. "
                "Note external report addresses need a DMARC record of their "
                "own authorizing the reports.",
            )
        )

    strict_tags = [t for t in ("adkim", "aspf") if record.tags.get(t) == "s"]
    if strict_tags:
        findings.append(
            Finding(
                domain,
                "DMARC_ALIGNMENT_STRICT",
                "INFO",
                f"{', '.join(strict_tags)}=s uses strict alignment",
                "Strict alignment requires the authenticated identity to "
                "match the From domain exactly; legitimate forwarders and "
                "subdomain senders fail more often under strict mode.",
                record.raw,
                "Keep s only if report data shows senders align strictly; "
                "otherwise relaxed (r) avoids false failures.",
            )
        )

    return findings
