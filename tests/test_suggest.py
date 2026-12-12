"""Suggested-record generation: exact rewrites, and no invented records."""

import json

from dmarc_drift.cli import main
from dmarc_drift.posture import build_domain_posture
from dmarc_drift.resolver import FixtureResolver
from dmarc_drift.suggest import suggested_records


def posture_for(zone, domain="example.org"):
    return build_domain_posture(domain, FixtureResolver(zone))


def by_name(posture):
    return {entry["name"]: entry for entry in suggested_records(posture)}


def test_dmarc_quarantine_and_partial_pct_rewrite_to_reject_at_100():
    zone = {
        "example.org": ["v=spf1 ip4:192.0.2.1 -all"],
        "_dmarc.example.org": [
            "v=DMARC1; p=quarantine; pct=50; rua=mailto:dmarc@example.org"],
    }
    found = by_name(posture_for(zone))
    entry = found["_dmarc.example.org"]
    assert entry["record"] == (
        "v=DMARC1; p=reject; pct=100; rua=mailto:dmarc@example.org")
    assert entry["fixes"] == ["DMARC_POLICY_QUARANTINE", "DMARC_PCT_PARTIAL"]


def test_dmarc_none_with_weaker_sp_and_no_rua_gets_full_corrected_record():
    zone = {
        "example.org": ["v=spf1 ip4:192.0.2.1 -all"],
        "_dmarc.example.org": ["v=DMARC1; p=none; sp=none"],
    }
    entry = by_name(posture_for(zone))["_dmarc.example.org"]
    assert entry["record"].startswith("v=DMARC1; p=reject; sp=reject;")
    assert "rua=mailto:dmarc@example.org" in entry["record"]
    assert "DMARC_POLICY_NONE" in entry["fixes"]
    # sp=none was not weaker than p=none, so no SP_WEAKER finding exists;
    # it follows p up to reject in the suggestion without claiming that fix.
    assert "DMARC_SP_WEAKER" not in entry["fixes"]
    assert "DMARC_RUA_MISSING" in entry["fixes"]


def test_dmarc_sp_weaker_than_reject_is_corrected_and_credited():
    zone = {
        "example.org": ["v=spf1 ip4:192.0.2.1 -all"],
        "_dmarc.example.org": [
            "v=DMARC1; p=reject; sp=quarantine; rua=mailto:dmarc@example.org"],
    }
    entry = by_name(posture_for(zone))["_dmarc.example.org"]
    assert entry["record"] == (
        "v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc@example.org")
    assert entry["fixes"] == ["DMARC_SP_WEAKER"]


def test_dmarc_bad_and_unknown_tags_are_dropped_from_suggestion():
    zone = {
        "example.org": ["v=spf1 ip4:192.0.2.1 -all"],
        "_dmarc.example.org": [
            "v=DMARC1; p=none; zz=1; rua=not-a-uri, mailto:dmarc@example.org"],
    }
    entry = by_name(posture_for(zone))["_dmarc.example.org"]
    assert "zz=1" not in entry["record"]
    assert "not-a-uri" not in entry["record"]
    assert "mailto:dmarc@example.org" in entry["record"]
    assert "DMARC_UNKNOWN_TAG" in entry["fixes"]
    assert "DMARC_BAD_REPORT_URI" in entry["fixes"]


def test_missing_dmarc_suggests_monitoring_template():
    zone = {"example.org": ["v=spf1 ip4:192.0.2.1 -all"]}
    entry = by_name(posture_for(zone))["_dmarc.example.org"]
    assert entry["record"] == "v=DMARC1; p=none; rua=mailto:dmarc@example.org"
    assert entry["fixes"] == ["DMARC_MISSING"]


def test_malformed_dmarc_produces_no_suggested_record():
    zone = {
        "example.org": ["v=spf1 ip4:192.0.2.1 -all"],
        "_dmarc.example.org": ["v=DMARC1; pct=50"],
    }
    assert "_dmarc.example.org" not in by_name(posture_for(zone))


def test_spf_missing_close_and_plus_all_rewrites():
    zone = {
        "example.org": ["v=spf1 ip4:192.0.2.1"],
        "_dmarc.example.org": [
            "v=DMARC1; p=reject; rua=mailto:dmarc@example.org"],
    }
    entry = by_name(posture_for(zone))["example.org"]
    assert entry["record"] == "v=spf1 ip4:192.0.2.1 -all"
    assert entry["fixes"] == ["SPF_NO_ALL"]

    zone["example.org"] = ["v=spf1 ip4:192.0.2.1 +all"]
    entry = by_name(posture_for(zone))["example.org"]
    assert entry["record"] == "v=spf1 ip4:192.0.2.1 -all"
    assert entry["fixes"] == ["SPF_ALL_PASS"]


def test_missing_spf_suggests_deny_all_with_caveat():
    zone = {
        "_dmarc.example.org": [
            "v=DMARC1; p=reject; rua=mailto:dmarc@example.org"],
    }
    entry = by_name(posture_for(zone))["example.org"]
    assert entry["record"] == "v=spf1 -all"
    assert "sends no mail" in entry["note"]


def test_spf_ptr_removed_from_suggestion():
    zone = {
        "example.org": ["v=spf1 ptr -all"],
        "_dmarc.example.org": [
            "v=DMARC1; p=reject; rua=mailto:dmarc@example.org"],
    }
    entry = by_name(posture_for(zone))["example.org"]
    assert entry["record"] == "v=spf1 -all"
    assert entry["fixes"] == ["SPF_PTR"]


def test_spf_redirect_record_is_not_rewritten():
    zone = {
        "example.org": ["v=spf1 ptr redirect=other.example"],
        "other.example": ["v=spf1 -all"],
        "_dmarc.example.org": [
            "v=DMARC1; p=reject; rua=mailto:dmarc@example.org"],
    }
    assert "example.org" not in by_name(posture_for(zone))


def _tlv(tag, content):
    length = len(content)
    if length < 0x80:
        header = bytes([length])
    else:
        raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
        header = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + header + content


def _rsa_spki(bits=2048):
    modulus = b"\x00" + bytes([0xC0]) + b"\x11" * (bits // 8 - 1)
    exponent = _tlv(0x02, b"\x01\x00\x01")
    rsa_pub = _tlv(0x30, _tlv(0x02, modulus) + exponent)
    alg = _tlv(0x30, bytes.fromhex("06092a864886f70d010101") + b"\x05\x00")
    return _tlv(0x30, alg + _tlv(0x03, b"\x00" + rsa_pub))


def test_dkim_testing_mode_record_drops_t_flag_keeps_key():
    import base64

    key = base64.b64encode(_rsa_spki()).decode("ascii")
    zone = {
        "example.org": ["v=spf1 ip4:192.0.2.1 -all"],
        "_dmarc.example.org": [
            "v=DMARC1; p=reject; rua=mailto:dmarc@example.org"],
        "sel1._domainkey.example.org": [f"v=DKIM1; k=rsa; t=y; p={key}"],
    }
    entry = by_name(posture_for(zone))["sel1._domainkey.example.org"]
    assert entry["record"] == f"v=DKIM1; k=rsa; p={key}"
    assert entry["fixes"] == ["DKIM_TESTING_MODE"]


def test_malformed_services_get_template_suggestions():
    zone = {
        "example.org": ["v=spf1 ip4:192.0.2.1 -all"],
        "_dmarc.example.org": [
            "v=DMARC1; p=reject; rua=mailto:dmarc@example.org"],
        "_mta-sts.example.org": ["garbage"],
        "_smtp._tls.example.org": ["garbage"],
    }
    found = by_name(posture_for(zone))
    assert found["_mta-sts.example.org"]["record"].startswith("v=STSv1; id=")
    assert found["_smtp._tls.example.org"]["record"] == (
        "v=TLSRPTv1; rua=mailto:tlsrpt@example.org")


def test_suggested_records_tolerates_wrong_typed_fields():
    posture = {
        "domain": "example.org",
        "findings": [{"code": ["DMARC_POLICY_NONE"]}],
        "dmarc": {"valid": True, "tags": ["p=none"]},
        "spf": {"valid": True, "terms": 5},
        "dkim": [{"testing": True}],
        "mtasts": "junk",
        "tlsrpt": 3,
    }
    assert suggested_records(posture) == []


def test_clean_posture_has_no_suggestions():
    zone = {
        "example.org": ["v=spf1 ip4:192.0.2.1 -all"],
        "_dmarc.example.org": [
            "v=DMARC1; p=reject; rua=mailto:dmarc@example.org"],
    }
    assert suggested_records(posture_for(zone)) == []


def test_audit_suggest_fix_human_and_json(capsys, tmp_path):
    zone = {
        "example.org": ["v=spf1 ip4:192.0.2.1 ?all"],
        "_dmarc.example.org": [
            "v=DMARC1; p=none; rua=mailto:dmarc@example.org"],
    }
    fixture = tmp_path / "zones.json"
    fixture.write_text(json.dumps(zone), encoding="utf-8")
    code = main(["audit", "example.org", "--from-fixture", str(fixture),
                 "--suggest-fix"])
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out.startswith("2 finding(s) need attention")
    assert "Suggested records" in captured.out
    assert "_dmarc.example.org TXT: v=DMARC1; p=reject;" in captured.out
    assert "example.org TXT: v=spf1 ip4:192.0.2.1 -all" in captured.out
    assert "WHY:" in captured.out and "EVIDENCE:" in captured.out
    assert "NEXT STEP:" in captured.out

    code = main(["audit", "example.org", "--from-fixture", str(fixture),
                 "--suggest-fix", "--json"])
    captured = capsys.readouterr()
    assert code == 1
    payload = json.loads(captured.out)
    fixes = payload["domains"][0]["suggested_fixes"]
    records = {entry["name"]: entry["record"] for entry in fixes}
    assert records["_dmarc.example.org"].startswith("v=DMARC1; p=reject;")
    assert records["example.org"] == "v=spf1 ip4:192.0.2.1 -all"


def test_audit_without_suggest_fix_has_no_suggested_records_key(capsys, tmp_path):
    zone = {"example.org": ["v=spf1 ip4:192.0.2.1 -all"]}
    fixture = tmp_path / "zones.json"
    fixture.write_text(json.dumps(zone), encoding="utf-8")
    assert main(["audit", "example.org", "--from-fixture", str(fixture),
                 "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert "suggested_fixes" not in payload["domains"][0]
