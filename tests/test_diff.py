"""Snapshot diffing: regression rules, cascade suppression, nasty input."""

import json

import pytest

from dmarc_drift.diff import diff_snapshots, load_snapshot
from dmarc_drift.posture import build_snapshot
from dmarc_drift.resolver import FixtureResolver

BASE_ZONE = {
    "example.org": ["v=spf1 ip4:192.0.2.1 -all"],
    "_dmarc.example.org": [
        "v=DMARC1; p=reject; rua=mailto:dmarc@example.org"],
}


def snap(zone, domains=("example.org",), created="2026-01-01T00:00:00+00:00"):
    return build_snapshot(list(domains), FixtureResolver(zone),
                          created_at=created)


def with_dmarc(record):
    zone = dict(BASE_ZONE)
    if record is None:
        zone.pop("_dmarc.example.org")
    else:
        zone["_dmarc.example.org"] = [record]
    return snap(zone)


def with_spf(record):
    zone = dict(BASE_ZONE)
    if record is None:
        zone.pop("example.org")
    else:
        zone["example.org"] = [record]
    return snap(zone)


def change_codes(result):
    return [(c["code"], c["kind"], c["severity"]) for c in result["changes"]]


def wrap(postures):
    return {"tool": "dmarc-drift", "schema": 1, "domains": postures}


def bare_posture(**overrides):
    posture = {
        "domain": "example.org",
        "dmarc": None,
        "spf": None,
        "dkim": {},
        "mtasts": {"present": False, "valid": False, "raw": ""},
        "tlsrpt": {"present": False, "valid": False, "raw": ""},
    }
    posture.update(overrides)
    return posture


def dkim_entry(**overrides):
    entry = {
        "selector": "sel",
        "present": True,
        "raw": "v=DKIM1; k=rsa; p=QUFB",
        "tags": {"v": "DKIM1", "k": "rsa", "p": "QUFB"},
        "errors": [],
        "key_type": "rsa",
        "key_bits": 2048,
        "testing": False,
        "empty_key": False,
    }
    entry.update(overrides)
    return entry


# -- basics -------------------------------------------------------------------


def test_identical_snapshots_have_no_changes():
    result = diff_snapshots(snap(BASE_ZONE), snap(BASE_ZONE))
    assert result["changes"] == []
    assert result["summary"] == {
        "regressions": 0,
        "improvements": 0,
        "changes": 0,
        "highest_regression_severity": None,
    }


def test_timestamps_and_source_do_not_create_changes():
    old = snap(BASE_ZONE, created="2026-01-01T00:00:00+00:00")
    new = snap(BASE_ZONE, created="2026-02-02T00:00:00+00:00")
    new["source"] = "live"
    assert diff_snapshots(old, new)["changes"] == []


def test_domain_added_and_removed_are_neutral_changes():
    added = diff_snapshots(
        snap(BASE_ZONE), snap(BASE_ZONE, domains=("example.org", "other.org")))
    assert ("DOMAIN_ADDED", "change", "INFO") in change_codes(added)
    assert added["summary"]["regressions"] == 0
    removed = diff_snapshots(
        snap(BASE_ZONE, domains=("example.org", "other.org")), snap(BASE_ZONE))
    assert ("DOMAIN_REMOVED", "change", "INFO") in change_codes(removed)


# -- DMARC rules --------------------------------------------------------------


def test_policy_downgrade_severities():
    to_none = diff_snapshots(
        snap(BASE_ZONE),
        with_dmarc("v=DMARC1; p=none; rua=mailto:dmarc@example.org"))
    assert change_codes(to_none) == [
        ("DMARC_POLICY_DOWNGRADED", "regression", "HIGH")]
    to_quar = diff_snapshots(
        snap(BASE_ZONE),
        with_dmarc("v=DMARC1; p=quarantine; rua=mailto:dmarc@example.org"))
    assert change_codes(to_quar) == [
        ("DMARC_POLICY_DOWNGRADED", "regression", "MEDIUM")]


def test_policy_upgrade_is_an_improvement():
    old = with_dmarc("v=DMARC1; p=none; rua=mailto:dmarc@example.org")
    result = diff_snapshots(old, snap(BASE_ZONE))
    assert change_codes(result) == [
        ("DMARC_POLICY_UPGRADED", "improvement", "INFO")]


def test_sp_downgrade_only_when_explicit():
    new = with_dmarc(
        "v=DMARC1; p=reject; sp=quarantine; rua=mailto:dmarc@example.org")
    result = diff_snapshots(snap(BASE_ZONE), new)
    assert change_codes(result) == [
        ("DMARC_SP_DOWNGRADED", "regression", "MEDIUM")]


def test_sp_downgrade_is_suppressed_when_p_downgrade_explains_it():
    old = with_dmarc(
        "v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc@example.org")
    new = with_dmarc("v=DMARC1; p=none; rua=mailto:dmarc@example.org")
    result = diff_snapshots(old, new)
    assert change_codes(result) == [
        ("DMARC_POLICY_DOWNGRADED", "regression", "HIGH")]


def test_np_downgrade():
    old = with_dmarc(
        "v=DMARC1; p=reject; sp=reject; np=reject; rua=mailto:d@example.org")
    new = with_dmarc(
        "v=DMARC1; p=reject; sp=reject; np=none; rua=mailto:d@example.org")
    result = diff_snapshots(old, new)
    assert change_codes(result) == [
        ("DMARC_NP_DOWNGRADED", "regression", "HIGH")]


def test_pct_decrease_severity_depends_on_policy():
    new = with_dmarc(
        "v=DMARC1; p=reject; pct=50; rua=mailto:dmarc@example.org")
    assert change_codes(diff_snapshots(snap(BASE_ZONE), new)) == [
        ("DMARC_PCT_DECREASED", "regression", "MEDIUM")]
    old_none = with_dmarc(
        "v=DMARC1; p=none; pct=100; rua=mailto:dmarc@example.org")
    new_none = with_dmarc(
        "v=DMARC1; p=none; pct=50; rua=mailto:dmarc@example.org")
    assert change_codes(diff_snapshots(old_none, new_none)) == [
        ("DMARC_PCT_DECREASED", "regression", "LOW")]


def test_rua_and_ruf_removed():
    old = with_dmarc(
        "v=DMARC1; p=reject; rua=mailto:a@example.org; "
        "ruf=mailto:b@example.org")
    result = diff_snapshots(old, with_dmarc("v=DMARC1; p=reject"))
    assert change_codes(result) == [
        ("DMARC_RUA_REMOVED", "regression", "LOW"),
        ("DMARC_RUF_REMOVED", "regression", "LOW"),
    ]


def test_rua_address_change_is_a_plain_change():
    new = with_dmarc("v=DMARC1; p=reject; rua=mailto:other@example.org")
    result = diff_snapshots(snap(BASE_ZONE), new)
    assert change_codes(result) == [
        ("DMARC_RUA_CHANGED", "change", "INFO")]


def test_dmarc_removed_and_became_invalid():
    removed = diff_snapshots(snap(BASE_ZONE), with_dmarc(None))
    assert change_codes(removed) == [
        ("DMARC_REMOVED", "regression", "HIGH")]
    invalid = diff_snapshots(snap(BASE_ZONE), with_dmarc("v=DMARC1"))
    assert change_codes(invalid) == [
        ("DMARC_BECAME_INVALID", "regression", "HIGH")]


def test_dmarc_added_and_became_valid_are_improvements():
    added = diff_snapshots(with_dmarc(None), snap(BASE_ZONE))
    assert change_codes(added) == [("DMARC_ADDED", "improvement", "INFO")]
    fixed = diff_snapshots(with_dmarc("v=DMARC1"), snap(BASE_ZONE))
    assert change_codes(fixed) == [
        ("DMARC_BECAME_VALID", "improvement", "INFO")]


def test_alignment_relaxed_is_a_plain_change():
    old = with_dmarc(
        "v=DMARC1; p=reject; adkim=s; aspf=s; rua=mailto:d@example.org")
    new = with_dmarc("v=DMARC1; p=reject; rua=mailto:d@example.org")
    result = diff_snapshots(old, new)
    assert change_codes(result) == [
        ("DMARC_ALIGNMENT_RELAXED", "change", "INFO")]


# -- SPF rules ----------------------------------------------------------------


def test_spf_all_downgrades():
    soft = diff_snapshots(snap(BASE_ZONE), with_spf("v=spf1 ip4:192.0.2.1 ~all"))
    assert change_codes(soft) == [("SPF_ALL_DOWNGRADED", "regression", "LOW")]
    plus = diff_snapshots(snap(BASE_ZONE), with_spf("v=spf1 ip4:192.0.2.1 +all"))
    assert change_codes(plus) == [("SPF_ALL_DOWNGRADED", "regression", "HIGH")]
    up_old = with_spf("v=spf1 ip4:192.0.2.1 ~all")
    upgraded = diff_snapshots(up_old, snap(BASE_ZONE))
    assert change_codes(upgraded) == [
        ("SPF_ALL_UPGRADED", "improvement", "INFO")]


def test_spf_removed_and_became_invalid():
    removed = diff_snapshots(snap(BASE_ZONE), with_spf(None))
    assert change_codes(removed) == [("SPF_REMOVED", "regression", "HIGH")]
    invalid = diff_snapshots(
        snap(BASE_ZONE), with_spf("v=spf1 frobnicate -all"))
    assert change_codes(invalid) == [
        ("SPF_BECAME_INVALID", "regression", "HIGH")]


def _chain_zone(includes):
    zone = dict(BASE_ZONE)
    names = [f"c{i}.example" for i in range(1, includes + 1)]
    zone["example.org"] = [f"v=spf1 include:{names[0]} -all"]
    for current, nxt in zip(names, names[1:]):
        zone[current] = [f"v=spf1 include:{nxt} -all"]
    zone[names[-1]] = ["v=spf1 -all"]
    return zone


def test_lookup_limit_crossing():
    crossed = diff_snapshots(snap(_chain_zone(5)), snap(_chain_zone(11)))
    assert ("SPF_LOOKUP_LIMIT_CROSSED", "regression", "HIGH") \
        in change_codes(crossed)
    plain = diff_snapshots(snap(_chain_zone(5)), snap(_chain_zone(6)))
    assert change_codes(plain) == [
        ("SPF_LOOKUP_COUNT_CHANGED", "change", "INFO")]


def test_void_limit_crossing():
    targets = {f"g{i}.example": {"A": []} for i in (1, 2, 3)}
    old_zone = dict(BASE_ZONE)
    old_zone["example.org"] = ["v=spf1 exists:g1.example -all"]
    old_zone.update(targets)
    new_zone = dict(old_zone)
    new_zone["example.org"] = [
        "v=spf1 exists:g1.example exists:g2.example exists:g3.example -all"]
    result = diff_snapshots(snap(old_zone), snap(new_zone))
    assert ("SPF_VOID_LIMIT_CROSSED", "regression", "HIGH") \
        in change_codes(result)


def test_spf_cycle_appeared():
    old_zone = dict(BASE_ZONE)
    old_zone["example.org"] = ["v=spf1 include:inc.example -all"]
    old_zone["inc.example"] = ["v=spf1 -all"]
    new_zone = dict(old_zone)
    new_zone["inc.example"] = ["v=spf1 include:example.org -all"]
    result = diff_snapshots(snap(old_zone), snap(new_zone))
    assert ("SPF_CYCLE_APPEARED", "regression", "HIGH") in change_codes(result)


def test_spf_redirect_target_changed():
    old_zone = dict(BASE_ZONE)
    old_zone["example.org"] = ["v=spf1 redirect=a.example"]
    old_zone["a.example"] = ["v=spf1 -all"]
    old_zone["b.example"] = ["v=spf1 -all"]
    new_zone = dict(old_zone)
    new_zone["example.org"] = ["v=spf1 redirect=b.example"]
    result = diff_snapshots(snap(old_zone), snap(new_zone))
    assert ("SPF_REDIRECT_CHANGED", "regression", "MEDIUM") \
        in change_codes(result)


def test_spf_all_change_behind_redirect_is_not_an_all_downgrade():
    old_zone = dict(BASE_ZONE)
    old_zone["example.org"] = ["v=spf1 -all redirect=a.example"]
    old_zone["a.example"] = ["v=spf1 -all"]
    new_zone = dict(old_zone)
    new_zone["example.org"] = ["v=spf1 +all redirect=a.example"]
    result = diff_snapshots(snap(old_zone), snap(new_zone))
    codes_only = [c[0] for c in change_codes(result)]
    assert not any(code.startswith("SPF_ALL") for code in codes_only)


# -- DKIM rules (hand-built entries; diff reads fields only) ------------------


def test_dkim_testing_appeared():
    old = wrap({"example.org": bare_posture(dkim={"sel": dkim_entry()})})
    new = wrap({"example.org": bare_posture(
        dkim={"sel": dkim_entry(testing=True)})})
    result = diff_snapshots(old, new)
    assert change_codes(result) == [
        ("DKIM_TESTING_APPEARED", "regression", "MEDIUM")]


def test_dkim_selector_removed():
    old = wrap({"example.org": bare_posture(dkim={"sel": dkim_entry()})})
    new = wrap({"example.org": bare_posture()})
    result = diff_snapshots(old, new)
    assert change_codes(result) == [
        ("DKIM_SELECTOR_REMOVED", "regression", "MEDIUM")]


def test_dkim_key_weakened_and_type_change():
    old = wrap({"example.org": bare_posture(dkim={"sel": dkim_entry()})})
    weaker = wrap({"example.org": bare_posture(
        dkim={"sel": dkim_entry(key_bits=1024)})})
    result = diff_snapshots(old, weaker)
    assert change_codes(result) == [
        ("DKIM_KEY_WEAKENED", "regression", "MEDIUM")]
    tiny = wrap({"example.org": bare_posture(
        dkim={"sel": dkim_entry(key_bits=512)})})
    assert change_codes(diff_snapshots(old, tiny))[0][2] == "HIGH"
    ed = wrap({"example.org": bare_posture(dkim={"sel": dkim_entry(
        key_type="ed25519", key_bits=256)})})
    typed = diff_snapshots(old, ed)
    assert change_codes(typed) == [
        ("DKIM_KEY_TYPE_CHANGED", "change", "INFO")]


def test_dkim_rotation_and_revocation():
    old = wrap({"example.org": bare_posture(dkim={"sel": dkim_entry()})})
    rotated_entry = dkim_entry(
        tags={"v": "DKIM1", "k": "rsa", "p": "QkJC"}, raw="v=DKIM1; p=QkJC")
    rotated = wrap({"example.org": bare_posture(
        dkim={"sel": rotated_entry})})
    assert change_codes(diff_snapshots(old, rotated)) == [
        ("DKIM_KEY_ROTATED", "change", "INFO")]
    revoked = wrap({"example.org": bare_posture(dkim={"sel": dkim_entry(
        empty_key=True, key_bits=None,
        tags={"v": "DKIM1", "k": "rsa", "p": ""}, raw="v=DKIM1; p=")})})
    assert change_codes(diff_snapshots(old, revoked)) == [
        ("DKIM_KEY_REVOKED", "change", "INFO")]


def test_dkim_malformed_new_suppresses_testing_rule():
    old = wrap({"example.org": bare_posture(dkim={"sel": dkim_entry()})})
    bad = wrap({"example.org": bare_posture(dkim={"sel": dkim_entry(
        testing=True, errors=["p tag is not valid base64"])})})
    result = diff_snapshots(old, bad)
    assert change_codes(result) == [
        ("DKIM_BECAME_MALFORMED", "regression", "MEDIUM")]


def test_dkim_error_entry_is_unknown_not_removed():
    old = wrap({"example.org": bare_posture(dkim={"sel": dkim_entry()})})
    new = wrap({"example.org": bare_posture(
        dkim={"sel": {"selector": "sel", "present": False,
                      "error": "sel._domainkey.example.org: timeout"}})})
    assert diff_snapshots(old, new)["changes"] == []


# -- MTA-STS / TLS-RPT --------------------------------------------------------


def test_mtasts_removed_and_tlsrpt_became_invalid():
    old_zone = dict(BASE_ZONE)
    old_zone["_mta-sts.example.org"] = ["v=STSv1; id=1"]
    old_zone["_smtp._tls.example.org"] = [
        "v=TLSRPTv1; rua=mailto:tlsrpt@example.org"]
    new_zone = dict(BASE_ZONE)
    new_zone["_smtp._tls.example.org"] = ["v=TLSRPTv1; rua=not-a-uri"]
    result = diff_snapshots(snap(old_zone), snap(new_zone))
    assert ("MTA_STS_REMOVED", "regression", "MEDIUM") in change_codes(result)
    assert ("TLS_RPT_BECAME_INVALID", "regression", "LOW") \
        in change_codes(result)


# -- summary, loading, nasty input --------------------------------------------


def test_summary_reports_highest_regression_severity():
    new = with_dmarc("v=DMARC1; p=none")
    result = diff_snapshots(snap(BASE_ZONE), new)
    assert result["summary"]["highest_regression_severity"] == "HIGH"
    assert result["summary"]["regressions"] >= 2


def test_load_snapshot_roundtrip(tmp_path):
    path = tmp_path / "snap.json"
    path.write_text(json.dumps(snap(BASE_ZONE)), encoding="utf-8")
    loaded = load_snapshot(path)
    assert set(loaded["domains"]) == {"example.org"}


@pytest.mark.parametrize("content", [
    "{not json",
    '[1, 2]',
    '{"schema": 99, "domains": {}}',
    '{"schema": 1}',
])
def test_load_snapshot_rejects_bad_files(tmp_path, content):
    path = tmp_path / "bad.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError, match="unsupported|not valid|top level|domains"):
        load_snapshot(path)


def test_load_snapshot_missing_file(tmp_path):
    with pytest.raises(ValueError, match="cannot read snapshot"):
        load_snapshot(tmp_path / "absent.json")


def test_load_snapshot_invalid_utf8_is_a_value_error(tmp_path):
    path = tmp_path / "bad.json"
    path.write_bytes(b"\xff\xfe{}")
    with pytest.raises(ValueError, match="not valid JSON"):
        load_snapshot(path)


@pytest.mark.parametrize("old,new", [
    (None, {}),
    ({}, {"domains": {}}),
    ({"domains": []}, {"domains": {}}),
    ({"domains": {}}, "nope"),
])
def test_diff_rejects_non_snapshots(old, new):
    with pytest.raises(ValueError):
        diff_snapshots(old, new)


def test_diff_tolerates_wrong_typed_posture_fields():
    old = wrap({"example.org": bare_posture(
        dmarc={"valid": True, "tags": {"p": "reject", "pct": 100}},
        spf={"valid": True, "all_qualifier": "-", "terms": []},
    )})
    new = wrap({"example.org": {
        "dmarc": {"valid": True, "tags": {"p": 7, "pct": True}},
        "spf": {"valid": True, "all_qualifier": 5,
                "lookup_count": "many", "terms": "junk"},
        "dkim": {"sel": "not-a-dict"},
        "mtasts": 42,
        "tlsrpt": [1, 2],
    }})
    result = diff_snapshots(old, new)  # must not raise
    assert isinstance(result["changes"], list)
    json.dumps(result)  # every change stays JSON-serializable


def test_diff_tolerates_huge_pct_digit_string():
    old = wrap({"example.org": bare_posture(
        dmarc={"valid": True, "tags": {"p": "reject", "pct": 100}})})
    new = wrap({"example.org": bare_posture(
        dmarc={"valid": True, "tags": {"p": "reject", "pct": "9" * 5000}})})
    result = diff_snapshots(old, new)  # must not raise
    assert isinstance(result["changes"], list)
    json.dumps(result)
    zeros = wrap({"example.org": bare_posture(
        dmarc={"valid": True,
               "tags": {"p": "reject", "pct": "0" * 5000 + "50"}})})
    codes = [c["code"] for c in diff_snapshots(old, zeros)["changes"]]
    assert "DMARC_PCT_DECREASED" in codes


def test_diff_tolerates_scalar_spf_terms():
    old = wrap({"example.org": bare_posture(
        spf={"valid": True, "all_qualifier": "-", "terms": []})})
    for terms in (5, 5.5, True, {"name": "all"}, "junk"):
        new = wrap({"example.org": bare_posture(
            spf={"valid": True, "all_qualifier": 5, "terms": terms})})
        result = diff_snapshots(old, new)  # must not raise
        assert isinstance(result["changes"], list)


def test_diff_tolerates_scalar_dkim_errors():
    old = wrap({"example.org": bare_posture(dkim={"sel": dkim_entry()})})
    for errors in (5, "oops", {"why": "bad"}):
        new = wrap({"example.org": bare_posture(
            dkim={"sel": dkim_entry(errors=errors)})})
        result = diff_snapshots(old, new)  # must not raise
        assert [c["code"] for c in result["changes"]] == [
            "DKIM_BECAME_MALFORMED"]


def test_diff_does_not_judge_void_counts_when_void_state_unknown():
    def spf_with(voids, void_complete):
        return {
            "valid": True,
            "all_qualifier": "-",
            "terms": [],
            "tree_summary": {
                "complete": True,
                "void_complete": void_complete,
                "total_lookups": 0,
                "total_voids": voids,
                "has_cycle": False,
                "cycle_paths": [],
            },
            "lookup_count_complete": True,
            "void_count_complete": void_complete,
            "void_count": voids if void_complete else None,
        }

    old = wrap({"example.org": bare_posture(spf=spf_with(0, False))})
    new = wrap({"example.org": bare_posture(spf=spf_with(3, False))})
    codes_only = [c["code"] for c in diff_snapshots(old, new)["changes"]]
    assert "SPF_VOID_LIMIT_CROSSED" not in codes_only
    assert "SPF_VOID_COUNT_CHANGED" not in codes_only


def test_diff_lookup_crossing_from_incomplete_new_tree_floor():
    def spf_with(lookups, complete):
        return {
            "valid": True,
            "all_qualifier": "-",
            "terms": [],
            "raw": "v=spf1 -all",
            "tree_summary": {
                "complete": complete,
                "void_complete": complete,
                "total_lookups": lookups,
                "total_voids": 0,
                "has_cycle": False,
                "cycle_paths": [],
            },
            "lookup_count_complete": complete,
            "lookup_count": lookups,
            "void_count_complete": complete,
            "void_count": 0,
        }

    old = wrap({"example.org": bare_posture(spf=spf_with(2, True))})
    # Counted floor of 21 in an incomplete tree proves the crossing.
    new = wrap({"example.org": bare_posture(spf=spf_with(21, False))})
    result = diff_snapshots(old, new)
    crossed = [c for c in result["changes"]
               if c["code"] == "SPF_LOOKUP_LIMIT_CROSSED"]
    assert len(crossed) == 1
    assert crossed[0]["kind"] == "regression"
    assert "at least 21" in crossed[0]["message"]
    # A floor under the limit in an incomplete tree proves nothing.
    quiet = wrap({"example.org": bare_posture(spf=spf_with(8, False))})
    quiet_codes = [c["code"] for c in diff_snapshots(old, quiet)["changes"]]
    assert "SPF_LOOKUP_LIMIT_CROSSED" not in quiet_codes
    assert "SPF_LOOKUP_COUNT_CHANGED" not in quiet_codes


def test_diff_tolerates_non_dict_posture():
    old = wrap({"example.org": bare_posture(
        dmarc={"valid": True, "tags": {"p": "reject"}})})
    new = wrap({"example.org": "garbage"})
    result = diff_snapshots(old, new)
    assert ("DMARC_REMOVED", "regression", "HIGH") in change_codes(result)
