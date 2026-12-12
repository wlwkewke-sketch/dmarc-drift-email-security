"""DMARC parser and audit rules, including malformed-input handling."""

import pytest

from dmarc_drift.dmarc import audit_dmarc, is_dmarc_record, parse_dmarc_record

CLEAN = "v=DMARC1; p=reject; rua=mailto:dmarc@example.org"


def codes(findings):
    return [finding.code for finding in findings]


def test_parse_full_record():
    record = parse_dmarc_record(
        "v=DMARC1; p=reject; sp=quarantine; pct=80; "
        "rua=mailto:a@example.org,mailto:b@example.org; ruf=mailto:c@example.org; "
        "adkim=s; fo=1; ri=86400"
    )
    assert record.valid
    assert record.policy == "reject"
    assert record.subdomain_policy == "quarantine"
    assert record.nonexistent_subdomain_policy == "quarantine"
    assert record.pct == 80
    assert record.rua == ["mailto:a@example.org", "mailto:b@example.org"]
    assert record.ruf == ["mailto:c@example.org"]
    assert record.tags["adkim"] == "s"
    assert record.tags["ri"] == 86400


def test_parse_defaults_and_np():
    record = parse_dmarc_record("v=DMARC1; p=quarantine")
    assert record.valid
    assert record.pct == 100
    assert record.subdomain_policy == "quarantine"  # sp defaults to p
    assert record.nonexistent_subdomain_policy == "quarantine"
    with_np = parse_dmarc_record("v=DMARC1; p=reject; sp=reject; np=none")
    assert with_np.nonexistent_subdomain_policy == "none"


def test_parse_case_whitespace_and_crlf():
    record = parse_dmarc_record("  V = DMARC1 ;\r\n\tP=REJECT ;\r\n")
    assert record.valid
    assert record.policy == "reject"


def test_parse_empty_and_garbage():
    assert not parse_dmarc_record("").valid
    record = parse_dmarc_record("hello there")
    assert not record.valid
    assert any("without '='" in e for e in record.errors)


@pytest.mark.parametrize("raw", [
    "p=reject; v=DMARC1",                    # v is not first
    "v=DMARC2; p=reject",                    # wrong version
    "v=DMARC1",                              # missing p
    "v=DMARC1; p=reject; p=none",            # duplicate tag
    "v=DMARC1; p=block",                     # bad disposition
    "v=DMARC1; p=reject; sp=block",          # bad sp disposition
    "v=DMARC1; p=reject; np=block",          # bad np disposition
    "v=DMARC1; p=reject; adkim=x",           # bad alignment mode
    "v=DMARC1; p=reject; fo=2",              # bad fo
    "v=DMARC1; p=reject; ri=-5",             # negative ri
    "v=DMARC1; p=reject; ri=soon",           # non-integer ri
    "v=DMARC1; p=reject; =x",                # empty tag name
    "v=DMARC1; p=reject; rf=bogus",          # bad failure-report format
])
def test_parse_invalid_records(raw):
    assert not parse_dmarc_record(raw).valid


@pytest.mark.parametrize("pct", ["101", "-1", "abc", "5.5", "+50", ""])
def test_parse_bad_pct(pct):
    record = parse_dmarc_record(f"v=DMARC1; p=reject; pct={pct}")
    assert not record.valid
    assert any("pct" in e for e in record.errors)


def test_parse_pct_leading_zeros():
    record = parse_dmarc_record("v=DMARC1; p=reject; pct=050")
    assert record.valid
    assert record.pct == 50


def test_parse_huge_digit_fields_do_not_crash():
    huge = "9" * 5000
    pct = parse_dmarc_record(f"v=DMARC1; p=reject; pct={huge}")
    assert not pct.valid
    assert any("pct" in e for e in pct.errors)
    ri = parse_dmarc_record(f"v=DMARC1; p=reject; ri={huge}")
    assert not ri.valid
    assert any("ri" in e for e in ri.errors)
    # RFC 7489 pct is 1*3DIGIT: leading zeros count toward the limit,
    # so a value padded past 3 digits is malformed even when the
    # number it spells out is in range (050 stays valid, see above).
    padded = parse_dmarc_record("v=DMARC1; p=reject; pct=" + "0" * 5000 + "50")
    assert not padded.valid
    assert any("pct" in e for e in padded.errors)
    assert not parse_dmarc_record("v=DMARC1; p=reject; pct=0050").valid


def test_parse_ri_unsigned_32bit_bound():
    # RFC 7489 ri is 1*10DIGIT and an unsigned 32-bit integer: every
    # value up to 4294967295 is accepted, anything above is not.
    top = parse_dmarc_record("v=DMARC1; p=reject; ri=4294967295")
    assert top.valid
    assert top.tags["ri"] == 4294967295
    for raw in ("4294967296", "9999999999", "10000000000"):
        record = parse_dmarc_record(f"v=DMARC1; p=reject; ri={raw}")
        assert not record.valid
        assert any("ri" in e for e in record.errors)
    # Leading zeros inside the 10-digit limit are still the same value.
    padded = parse_dmarc_record("v=DMARC1; p=reject; ri=00086400")
    assert padded.valid
    assert padded.tags["ri"] == 86400
    assert parse_dmarc_record(
        "v=DMARC1; p=reject; ri=0000000001").tags["ri"] == 1
    # Past 10 total digits the value is malformed however it is padded.
    assert not parse_dmarc_record(
        "v=DMARC1; p=reject; ri=00000000001").valid
    assert not parse_dmarc_record(
        "v=DMARC1; p=reject; ri=" + "0" * 5000 + "86400").valid


def test_rf_tag_is_known_and_clean_record_is_quiet():
    for fmt in ("afrf", "iodef", "AFRF"):
        record = parse_dmarc_record(
            f"v=DMARC1; p=reject; rua=mailto:a@example.org; rf={fmt}")
        assert record.valid
        assert record.warnings == []
        assert record.tags["rf"] == fmt.lower() if fmt == "AFRF" else True
    findings = audit_dmarc(
        "example.org",
        ["v=DMARC1; p=reject; rua=mailto:a@example.org; rf=afrf"], [])
    assert findings == []


def test_unknown_tag_containing_mailto_is_not_a_bad_uri():
    raw = "v=DMARC1; p=reject; rua=mailto:a@example.org; mailto=zz; zzmailtott=1"
    findings = audit_dmarc("example.org", [raw], [])
    assert codes(findings) == ["DMARC_UNKNOWN_TAG"]
    assert "mailto" in findings[0].evidence


def test_parse_unknown_tag_and_bad_rua_are_warnings_only():
    record = parse_dmarc_record("v=DMARC1; p=reject; zz=1; rua=dmarc@example.org")
    assert record.valid
    assert any("unknown tag 'zz'" in w for w in record.warnings)
    assert any("mailto" in w for w in record.warnings)


def test_parse_wrong_type_is_one_error():
    record = parse_dmarc_record(123)
    assert not record.valid
    assert record.errors == ["record is not text"]
    assert record.raw == ""


def test_parse_unicode_value_does_not_crash():
    record = parse_dmarc_record(
        "v=DMARC1; p=reject; rua=mailto:dmarc@exämple.org")
    assert record.valid


@pytest.mark.parametrize("text,expected", [
    ("v=DMARC1; p=none", True),
    ("  v=DMARC1; p=none", True),
    ("V=DMARC1; p=none", True),
    ("v=DMARC12; p=none", False),
    ("xv=DMARC1; p=none", False),
    ("v=spf1 -all", False),
    ("", False),
])
def test_is_dmarc_record(text, expected):
    assert is_dmarc_record(text) is expected


@pytest.mark.parametrize("text", [123, None, b"v=DMARC1; p=none"])
def test_is_dmarc_record_wrong_types(text):
    assert is_dmarc_record(text) is False


def test_audit_clean_reject_has_no_findings():
    assert audit_dmarc("example.org", [CLEAN], []) == []


def test_audit_policy_none_and_quarantine():
    none = audit_dmarc(
        "example.org",
        ["v=DMARC1; p=none; rua=mailto:a@example.org"], [])
    assert codes(none) == ["DMARC_POLICY_NONE"]
    quar = audit_dmarc(
        "example.org",
        ["v=DMARC1; p=quarantine; rua=mailto:a@example.org"], [])
    assert codes(quar) == ["DMARC_POLICY_QUARANTINE"]
    assert quar[0].severity == "LOW"


def test_audit_missing():
    findings = audit_dmarc("example.org", [], [])
    assert codes(findings) == ["DMARC_MISSING"]
    assert findings[0].severity == "HIGH"


def test_audit_wrong_name_is_the_only_finding_when_only_stray():
    # The stray apex record explains the missing _dmarc record; emitting
    # both would be a cascade.
    findings = audit_dmarc("example.org", [], ["v=DMARC1; p=reject"])
    assert codes(findings) == ["DMARC_WRONG_NAME"]


def test_audit_wrong_name_alongside_valid_record():
    findings = audit_dmarc("example.org", [CLEAN], ["v=DMARC1; p=reject"])
    assert codes(findings) == ["DMARC_WRONG_NAME"]


def test_audit_malformed_is_exactly_one_finding():
    findings = audit_dmarc("example.org", ["v=DMARC1"], [])
    assert codes(findings) == ["DMARC_MALFORMED"]
    findings = audit_dmarc("example.org", ["hello"], [])
    assert codes(findings) == ["DMARC_MALFORMED"]
    assert "hello" in findings[0].evidence


def test_audit_multiple_records_is_one_finding():
    findings = audit_dmarc("example.org", [CLEAN, CLEAN], [])
    assert codes(findings) == ["DMARC_MULTIPLE"]


def test_audit_warnings_are_merged_per_kind():
    raw = "v=DMARC1; p=reject; rua=foo,bar; zz=1; yy=2"
    findings = audit_dmarc("example.org", [raw], [])
    assert codes(findings) == ["DMARC_BAD_REPORT_URI", "DMARC_UNKNOWN_TAG"]
    assert "foo" in findings[0].evidence and "bar" in findings[0].evidence
    assert "'zz'" in findings[1].evidence and "'yy'" in findings[1].evidence


def test_audit_strict_alignment_is_one_finding_for_both_tags():
    raw = CLEAN + "; adkim=s; aspf=s"
    findings = audit_dmarc("example.org", [raw], [])
    assert codes(findings) == ["DMARC_ALIGNMENT_STRICT"]
    assert "adkim" in findings[0].title and "aspf" in findings[0].title


def test_audit_sp_weaker_and_np_weaker():
    sp = audit_dmarc(
        "example.org",
        ["v=DMARC1; p=reject; sp=quarantine; rua=mailto:a@example.org"], [])
    assert codes(sp) == ["DMARC_SP_WEAKER"]
    np_findings = audit_dmarc(
        "example.org",
        ["v=DMARC1; p=reject; sp=reject; np=none; rua=mailto:a@example.org"],
        [])
    assert codes(np_findings) == ["DMARC_NP_WEAKER"]


def test_audit_sp_equal_or_absent_is_quiet():
    equal = audit_dmarc(
        "example.org",
        ["v=DMARC1; p=reject; sp=reject; rua=mailto:a@example.org"], [])
    assert equal == []


def test_audit_rua_missing_and_pct_partial():
    findings = audit_dmarc(
        "example.org", ["v=DMARC1; p=reject; pct=25"], [])
    assert codes(findings) == ["DMARC_PCT_PARTIAL", "DMARC_RUA_MISSING"]
    assert findings[0].severity == "MEDIUM"


def test_audit_unknown_lookup_suppresses_missing():
    assert audit_dmarc("example.org", [], [], dmarc_unknown=True) == []
    stray = audit_dmarc("example.org", [], ["v=DMARC1; p=reject"],
                        dmarc_unknown=True)
    assert codes(stray) == ["DMARC_WRONG_NAME"]
    apex_unknown = audit_dmarc("example.org", [], ["v=DMARC1; p=reject"],
                               apex_unknown=True)
    assert codes(apex_unknown) == ["DMARC_MISSING"]


def test_audit_wrong_typed_texts_do_not_crash():
    findings = audit_dmarc("example.org", [123, None], [456])
    assert codes(findings) == ["DMARC_MALFORMED"]


def test_audit_huge_unknown_tag_list_is_one_finding():
    tags = "; ".join(f"t{i}=x" for i in range(500))
    raw = f"v=DMARC1; p=reject; rua=mailto:a@example.org; {tags}"
    findings = audit_dmarc("example.org", [raw], [])
    assert codes(findings) == ["DMARC_UNKNOWN_TAG"]
