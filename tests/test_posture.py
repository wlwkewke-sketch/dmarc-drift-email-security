"""Posture assembly: combining every signal into one domain snapshot."""

import pytest

from dmarc_drift.posture import build_domain_posture, build_snapshot
from dmarc_drift.resolver import FixtureResolver, ResolverError

CLEAN_ZONE = {
    "example.org": ["v=spf1 ip4:192.0.2.1 -all"],
    "_dmarc.example.org": [
        "v=DMARC1; p=reject; rua=mailto:dmarc@example.org"],
    "_mta-sts.example.org": ["v=STSv1; id=20260101"],
    "_smtp._tls.example.org": ["v=TLSRPTv1; rua=mailto:tlsrpt@example.org"],
}


def codes(posture):
    return [f["code"] for f in posture["findings"]]


def test_clean_domain_has_no_findings():
    posture = build_domain_posture("example.org", FixtureResolver(CLEAN_ZONE))
    assert posture["findings"] == []
    assert posture["resolver_errors"] == []
    assert posture["dmarc"]["valid"]
    assert posture["dmarc"]["effective_policy"] == "reject"
    assert posture["spf"]["valid"]
    assert posture["spf"]["lookup_count"] == 0
    assert posture["spf"]["lookup_count_complete"] is True
    assert posture["spf"]["void_count"] == 0
    assert posture["spf"]["void_count_complete"] is True
    assert posture["spf"]["tree_summary"]["void_complete"] is True
    assert posture["mtasts"]["valid"]
    assert posture["tlsrpt"]["valid"]
    assert posture["bimi_dmarc_ready"] is True


def test_bimi_dmarc_ready_needs_full_enforcement():
    zone = dict(CLEAN_ZONE)
    zone["_dmarc.example.org"] = [
        "v=DMARC1; p=quarantine; pct=50; rua=mailto:dmarc@example.org"]
    posture = build_domain_posture("example.org", FixtureResolver(zone))
    assert posture["bimi_dmarc_ready"] is False


def test_domain_is_normalized():
    posture = build_domain_posture("EXAMPLE.org.", FixtureResolver(CLEAN_ZONE))
    assert posture["domain"] == "example.org"


def test_snapshot_dedupes_and_stamps():
    snapshot = build_snapshot(
        ["example.org", "EXAMPLE.org.", "example.org"],
        FixtureResolver(CLEAN_ZONE),
        created_at="2026-01-01T00:00:00+00:00",
    )
    assert list(snapshot["domains"]) == ["example.org"]
    assert snapshot["schema"] == 1
    assert snapshot["created_at"] == "2026-01-01T00:00:00+00:00"
    assert snapshot["source"] == "fixture"


def test_snapshot_with_no_domains_is_an_empty_map():
    snapshot = build_snapshot([], FixtureResolver({}),
                              created_at="2026-01-01T00:00:00+00:00")
    assert snapshot["domains"] == {}


def test_dkim_selectors_discovered_from_fixture_names():
    zone = dict(CLEAN_ZONE)
    zone["sel1._domainkey.example.org"] = ["v=DKIM1; k=rsa; p="]
    posture = build_domain_posture("example.org", FixtureResolver(zone))
    assert list(posture["dkim"]) == ["sel1"]
    assert "DKIM_KEY_REVOKED" in codes(posture)


def test_dkim_selector_published_as_cname_is_found():
    zone = dict(CLEAN_ZONE)
    zone["sel1._domainkey.example.org"] = {"CNAME": ["sel1.vendor.example"]}
    zone["sel1.vendor.example"] = ["v=DKIM1; k=rsa; t=y; p="]
    posture = build_domain_posture("example.org", FixtureResolver(zone))
    assert posture["dkim"]["sel1"]["present"] is True
    assert posture["dkim"]["sel1"]["testing"] is True
    assert "DKIM_KEY_REVOKED" in codes(posture)


def test_dotted_dkim_selector_is_discovered():
    zone = dict(CLEAN_ZONE)
    zone["a.b._domainkey.example.org"] = ["v=DKIM1; k=rsa; p="]
    posture = build_domain_posture("example.org", FixtureResolver(zone))
    assert list(posture["dkim"]) == ["a.b"]
    assert "DKIM_KEY_REVOKED" in codes(posture)


def test_explicit_selector_case_does_not_duplicate():
    zone = dict(CLEAN_ZONE)
    zone["sel._domainkey.example.org"] = ["v=DKIM1; k=rsa; p="]
    posture = build_domain_posture(
        "example.org", FixtureResolver(zone), selectors=["SEL"])
    assert list(posture["dkim"]) == ["sel"]
    assert codes(posture).count("DKIM_KEY_REVOKED") == 1


def test_explicit_selector_missing_from_fixture_is_flagged():
    posture = build_domain_posture(
        "example.org", FixtureResolver(CLEAN_ZONE), selectors=["GHOST"])
    assert posture["dkim"]["ghost"]["present"] is False
    assert "DKIM_SELECTOR_MISSING" in codes(posture)


class _FailingResolver:
    def __init__(self, fail_names):
        self._fail = set(fail_names)

    def txt(self, name):
        if name in self._fail:
            raise ResolverError("simulated DNS failure")
        return FixtureResolver(CLEAN_ZONE).txt(name)

    def a(self, name):
        return []

    def mx(self, name):
        return []


def test_resolver_failure_is_unknown_not_missing():
    resolver = _FailingResolver(
        {"example.org", "_dmarc.example.org",
         "_mta-sts.example.org", "_smtp._tls.example.org"})
    posture = build_domain_posture("example.org", resolver)
    assert posture["findings"] == []
    assert posture["dmarc"] is None
    assert posture["spf"] is None
    assert len(posture["resolver_errors"]) == 4
    assert "_dmarc.example.org: simulated DNS failure" \
        in posture["resolver_errors"]


def test_partial_resolver_failure_only_suppresses_that_signal():
    resolver = _FailingResolver({"_dmarc.example.org"})
    posture = build_domain_posture("example.org", resolver)
    assert "DMARC_MISSING" not in codes(posture)
    assert posture["resolver_errors"] == [
        "_dmarc.example.org: simulated DNS failure"]


def test_max_depth_is_wired_through():
    zone = {"example.org": ["v=spf1 include:a.example -all"]}
    for i in range(1, 6):
        zone[f"c{i}.example"] = ["v=spf1 -all"]
    zone["a.example"] = ["v=spf1 include:b.example -all"]
    zone["b.example"] = ["v=spf1 include:c1.example -all"]
    zone["c1.example"] = ["v=spf1 include:c2.example -all"]
    zone["c2.example"] = ["v=spf1 include:c3.example -all"]
    zone["c3.example"] = ["v=spf1 include:c4.example -all"]
    zone["c4.example"] = ["v=spf1 include:c5.example -all"]
    posture = build_domain_posture(
        "example.org", FixtureResolver(zone), max_depth=2)
    summary = posture["spf"]["tree_summary"]
    assert summary["complete"] is False
    assert any("max depth" in e for e in summary["errors"])


def test_service_records_must_be_one_well_formed_record():
    # Fields glued together across two TXT records do not make a valid
    # record, and a mailto URI without an address is not a report address.
    zone = dict(CLEAN_ZONE)
    zone["_mta-sts.example.org"] = ["v=STSv1", "id=20260101"]
    zone["_smtp._tls.example.org"] = ["v=TLSRPTv1; rua=mailto:garbage"]
    posture = build_domain_posture("example.org", FixtureResolver(zone))
    assert posture["mtasts"]["valid"] is False
    assert posture["tlsrpt"]["valid"] is False
    assert "MTA_STS_MALFORMED" in codes(posture)
    assert "TLS_RPT_MALFORMED" in codes(posture)

    # The version tag must come first (RFC 8461 / RFC 8460 record shapes).
    zone = dict(CLEAN_ZONE)
    zone["_mta-sts.example.org"] = ["id=20260101; v=STSv1"]
    posture = build_domain_posture("example.org", FixtureResolver(zone))
    assert posture["mtasts"]["valid"] is False


def test_mtasts_and_tlsrpt_malformed_findings():
    zone = dict(CLEAN_ZONE)
    zone["_mta-sts.example.org"] = ["v=STSv2; id=1"]
    zone["_smtp._tls.example.org"] = ["v=TLSRPTv1; rua=not-a-uri"]
    posture = build_domain_posture("example.org", FixtureResolver(zone))
    assert "MTA_STS_MALFORMED" in codes(posture)
    assert "TLS_RPT_MALFORMED" in codes(posture)


def test_wrong_typed_txt_values_become_malformed_findings():
    class Weird:
        def txt(self, name):
            return [123]

        def a(self, name):
            return []

        def mx(self, name):
            return []

    posture = build_domain_posture("example.org", Weird())
    assert "DMARC_MALFORMED" in codes(posture)
    # The coerced "123" apex TXT is no SPF attempt, so SPF is simply missing.
    assert "SPF_MISSING" in codes(posture)
    assert "SPF_MALFORMED" not in codes(posture)


def test_snapshot_findings_are_stored_with_codes():
    zone = dict(CLEAN_ZONE)
    zone["_dmarc.example.org"] = ["v=DMARC1; p=none"]
    snapshot = build_snapshot(
        ["example.org"], FixtureResolver(zone),
        created_at="2026-01-01T00:00:00+00:00")
    found = snapshot["domains"]["example.org"]["findings"]
    assert {f["code"] for f in found} >= {"DMARC_POLICY_NONE", "DMARC_RUA_MISSING"}


@pytest.mark.parametrize("bad", [None, 42])
def test_snapshot_tolerates_wrong_typed_domain_entries(bad):
    snapshot = build_snapshot(
        [bad, "example.org"], FixtureResolver(CLEAN_ZONE),
        created_at="2026-01-01T00:00:00+00:00")
    assert list(snapshot["domains"]) == ["example.org"]
