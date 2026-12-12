"""SPF parser, recursive evaluator, and audit rules."""

import pytest

from dmarc_drift.resolver import FixtureResolver, ResolverError
from dmarc_drift.spf import (
    audit_spf,
    evaluate_spf,
    is_spf_record,
    parse_spf_record,
)


def codes(findings):
    return [finding.code for finding in findings]


def summary(**overrides):
    base = {
        "total_lookups": 0,
        "total_voids": 0,
        "complete": True,
        "has_cycle": False,
        "cycle_paths": [],
        "errors": [],
        "warnings": [],
        "top_contributors": [],
    }
    base.update(overrides)
    return base


# -- parsing ------------------------------------------------------------------


@pytest.mark.parametrize("text,expected", [
    ("v=spf1", True),
    ("v=spf1 -all", True),
    ("  v=spf1\t-all", True),
    ("v=spf1x -all", False),
    ("v=spf10 -all", False),
    ("xv=spf1 -all", False),
    ("V=SPF1 -all", False),
    ("", False),
])
def test_is_spf_record(text, expected):
    assert is_spf_record(text) is expected


def test_is_spf_record_wrong_types():
    assert is_spf_record(123) is False
    assert is_spf_record(None) is False


def test_parse_bare_record_is_valid():
    record = parse_spf_record("v=spf1")
    assert record.valid
    assert record.terms == []
    assert record.all_term is None
    assert record.top_level_lookup_count == 0


def test_parse_full_record():
    record = parse_spf_record(
        "v=spf1 ip4:192.0.2.1 ip6:2001:db8::1 include:inc.example "
        "a mx exists:probe.example -all"
    )
    assert record.valid
    assert record.all_qualifier == "-"
    assert record.top_level_lookup_count == 4  # include, a, mx, exists


def test_parse_qualifiers():
    record = parse_spf_record("v=spf1 +ip4:192.0.2.1 ~all")
    assert record.valid
    assert record.terms[0].qualifier == "+"
    assert record.all_qualifier == "~"
    assert parse_spf_record("v=spf1 all").all_qualifier == "+"


def test_parse_modifiers():
    record = parse_spf_record("v=spf1 redirect=other.example")
    assert record.valid
    assert record.redirect == "other.example"
    assert record.top_level_lookup_count == 1
    exp = parse_spf_record("v=spf1 exp=why.example -all")
    assert exp.valid
    assert exp.top_level_lookup_count == 0
    unknown = parse_spf_record("v=spf1 foo=bar -all")
    assert unknown.valid  # unknown modifiers are ignored by receivers


def test_parse_modifier_errors():
    assert not parse_spf_record("v=spf1 +redirect=a.example").valid
    assert not parse_spf_record("v=spf1 redirect=").valid
    assert not parse_spf_record("v=spf1 =foo -all").valid
    dup = parse_spf_record("v=spf1 redirect=a.example redirect=b.example")
    assert not dup.valid
    assert any("multiple redirect" in e for e in dup.errors)


@pytest.mark.parametrize("raw", [
    "v=spf1 frobnicate -all",
    "v=spf1 include: -all",
    "v=spf1 include -all",
    "v=spf1 -all:extra",
    "v=spf1 ip4: -all",
    "v=spf1 ip4:999.1.1.1 -all",
    "v=spf1 ip4:192.0.2.1/33 -all",
    "v=spf1 ip4:2001:db8::1 -all",
    "v=spf1 ip6:192.0.2.1 -all",
    "v=spf1 ip6:2001:db8::1/129 -all",
    "v=spf1 include:bad!.example -all",
    "v=spf1 a:example.com/999 -all",     # cidr length past IPv4 bits
    "v=spf1 a:example.com/abc -all",     # non-numeric cidr
    "v=spf1 a:example.com/24/64 -all",   # single slashes, not dual cidr
    "v=spf1 a:example.com/24//999 -all",  # second length past IPv6 bits
    "v=spf1 a/999 -all",                 # bare cidr past IPv4 bits
    "v=spf1 a// -all",                   # bare dual cidr with no lengths
    "v=spf1 a:example.com// -all",       # dual cidr with no lengths
    "v=spf1 a///64 -all",                # triple slash is not dual cidr
    "v=spf1 a: -all",                    # colon with no domain
    "v=spf1 mx: -all",                   # colon with no domain
    "v=spf1 ptr: -all",                  # colon with no domain
    "v=spf1 exists:example.com/24 -all",  # exists takes no cidr
    "v=spf1 include:example.com/24 -all",  # include takes no cidr
    "v=spf1 ptr:example.com/24 -all",    # ptr takes no cidr
    "v=spf1 include/example.com -all",   # include needs ':' not '/'
])
def test_parse_invalid_records(raw):
    assert not parse_spf_record(raw).valid


def test_parse_valid_ip_forms():
    record = parse_spf_record(
        "v=spf1 ip4:192.0.2.1/24 ip6:2001:db8::1/128 -all")
    assert record.valid
    dual = parse_spf_record(
        "v=spf1 a:example.com/24//64 mx/24 a/24//64 -all")
    assert dual.valid
    # RFC 7208 dual-cidr-length: both cidr parts are optional, so the
    # IPv6-only forms a//64 and a:domain//64 are valid.
    ipv6_only = parse_spf_record(
        "v=spf1 a//64 mx//64 a:example.com//64 mx:example.com//64 -all")
    assert ipv6_only.valid


def test_parse_macro_exists_is_accepted():
    record = parse_spf_record("v=spf1 exists:%{i}.example -all")
    assert record.valid


def test_parse_huge_cidr_digits_do_not_crash():
    huge = "9" * 5000
    assert not parse_spf_record(f"v=spf1 ip4:192.0.2.1/{huge} -all").valid
    assert not parse_spf_record(f"v=spf1 a:example.org/{huge} -all").valid
    assert not parse_spf_record(f"v=spf1 a/{huge} -all").valid
    zeros = parse_spf_record("v=spf1 ip4:192.0.2.1/" + "0" * 5000 + "24 -all")
    assert zeros.valid


def test_parse_wrong_type():
    record = parse_spf_record(None)
    assert not record.valid
    assert record.errors == ["record is not text"]


# -- evaluation ---------------------------------------------------------------


def test_evaluate_simple_include_chain():
    fx = FixtureResolver({
        "example.org": ["v=spf1 include:a.example -all"],
        "a.example": ["v=spf1 include:b.example -all"],
        "b.example": ["v=spf1 ip4:192.0.2.1 -all"],
    })
    tree = evaluate_spf("example.org", fx)
    assert tree.total_lookups == 2
    assert tree.complete
    assert not tree.permerror_predicted


def test_evaluate_terms_after_all_are_not_counted():
    # RFC 7208: evaluation stops at the first matching mechanism and
    # all matches every host, so terms after all induce no lookups.
    zone = {"example.org": [
        "v=spf1 -all " + " ".join(f"exists:p{i}.example" for i in range(12))]}
    for i in range(12):
        zone[f"p{i}.example"] = {"A": ["192.0.2.1"]}
    tree = evaluate_spf("example.org", FixtureResolver(zone))
    assert tree.total_lookups == 0
    assert not tree.over_budget
    assert [child.term for child in tree.root.children] == ["-all"]
    findings = audit_spf("example.org", zone["example.org"], tree.to_dict())
    assert "SPF_LOOKUP_BUDGET_EXCEEDED" not in codes(findings)
    # Terms before all still count; an include after all is not expanded.
    fx = FixtureResolver({
        "example.org": ["v=spf1 include:inc.example -all include:inc.example"],
        "inc.example": ["v=spf1 exists:probe.example -all"],
        "probe.example": {"A": ["192.0.2.9"]},
    })
    tree = evaluate_spf("example.org", fx)
    assert tree.total_lookups == 2


def test_evaluate_double_include_counts_twice():
    fx = FixtureResolver({
        "example.org": ["v=spf1 include:inc.example include:inc.example -all"],
        "inc.example": ["v=spf1 ip4:192.0.2.1 -all"],
    })
    tree = evaluate_spf("example.org", fx)
    assert tree.total_lookups == 2
    assert len(tree.root.children) == 3


def test_evaluate_cycle_names_the_path():
    fx = FixtureResolver({
        "example.org": ["v=spf1 include:a.example -all"],
        "a.example": ["v=spf1 include:b.example -all"],
        "b.example": ["v=spf1 include:a.example -all"],
    })
    tree = evaluate_spf("example.org", fx)
    assert tree.has_cycle
    assert tree.cycle_paths == [
        "example.org -> a.example -> b.example -> a.example"]
    assert tree.permerror_predicted


def test_evaluate_self_include_is_a_cycle():
    fx = FixtureResolver({
        "example.org": ["v=spf1 include:example.org -all"],
    })
    tree = evaluate_spf("example.org", fx)
    assert tree.cycle_paths == ["example.org -> example.org"]


def test_evaluate_redirect_ignores_mechanisms():
    fx = FixtureResolver({
        "example.org": ["v=spf1 ip4:192.0.2.1 redirect=t.example"],
        "t.example": ["v=spf1 -all"],
    })
    tree = evaluate_spf("example.org", fx)
    assert tree.total_lookups == 1
    assert [child.kind for child in tree.root.children] == ["redirect"]
    assert any("ignore the mechanisms" in w for w in tree.warnings)


def test_evaluate_void_include_known_name_is_complete():
    fx = FixtureResolver({
        "example.org": ["v=spf1 include:empty.example -all"],
        "empty.example": {"A": ["192.0.2.5"]},
    })
    tree = evaluate_spf("example.org", fx)
    assert tree.total_voids == 1
    assert tree.complete
    child = tree.root.children[0]
    assert child.void
    assert "not present in fixture" not in " ".join(child.notes)


def test_evaluate_void_include_absent_name_is_incomplete():
    fx = FixtureResolver({
        "example.org": ["v=spf1 include:ghost.example -all"],
    })
    tree = evaluate_spf("example.org", fx)
    assert tree.total_voids == 1
    assert not tree.complete
    assert "not present in fixture" in " ".join(tree.root.children[0].notes)


def test_evaluate_a_mx_exists_voids_on_empty_target():
    fx = FixtureResolver({
        "example.org": [
            "v=spf1 a:target.example mx:target.example "
            "exists:target.example -all"
        ],
        "target.example": {"TXT": []},
    })
    tree = evaluate_spf("example.org", fx)
    assert tree.total_lookups == 3
    assert tree.total_voids == 3
    assert tree.complete
    assert tree.over_void_limit


def test_evaluate_a_with_only_aaaa_data_is_not_void():
    fx = FixtureResolver({
        "example.org": ["v=spf1 a:target.example -all"],
        "target.example": {"AAAA": ["2001:db8::1"]},
    })
    tree = evaluate_spf("example.org", fx)
    assert tree.total_voids == 0
    assert tree.void_complete
    assert not tree.root.children[0].void


def test_evaluate_txt_only_resolver_leaves_void_state_unknown():
    class Stub:
        def txt(self, name):
            if name == "example.org":
                return ["v=spf1 a:dead.example exists:dead.example "
                        "mx:dead.example ptr -all"]
            return []

        def a(self, name):
            return []

        def mx(self, name):
            return []

    tree = evaluate_spf("example.org", Stub())
    assert tree.total_lookups == 4
    assert tree.total_voids == 0
    # Lookup counts are known from the record, void counts are not.
    assert tree.complete
    assert not tree.void_complete
    assert tree.to_dict()["void_complete"] is False


def test_evaluate_ptr_void_state_is_never_claimed():
    fx = FixtureResolver({"example.org": ["v=spf1 ptr -all"]})
    tree = evaluate_spf("example.org", fx)
    assert tree.total_lookups == 1
    assert tree.total_voids == 0
    assert not tree.void_complete


def _chain(depth):
    records = {}
    names = [f"c{i}.example" for i in range(1, depth + 1)]
    records["example.org"] = [f"v=spf1 include:{names[0]} -all"]
    for current, nxt in zip(names, names[1:]):
        records[current] = [f"v=spf1 include:{nxt} -all"]
    records[names[-1]] = ["v=spf1 -all"]
    return FixtureResolver(records)


def test_evaluate_budget_crossed_at_eleven_lookups():
    tree = evaluate_spf("example.org", _chain(11))
    assert tree.total_lookups == 11
    assert tree.over_budget
    assert tree.complete
    tree10 = evaluate_spf("example.org", _chain(10))
    assert tree10.total_lookups == 10
    assert not tree10.over_budget


def test_evaluate_max_depth_stops_and_marks_incomplete():
    tree = evaluate_spf("example.org", _chain(5), max_depth=2)
    assert not tree.complete
    assert any("max depth" in e for e in tree.errors)


def test_evaluate_ptr_costs_one_and_is_noted_deprecated():
    fx = FixtureResolver({"example.org": ["v=spf1 ptr -all"]})
    tree = evaluate_spf("example.org", fx)
    assert tree.total_lookups == 1
    notes = " ".join(tree.root.children[0].notes)
    assert "deprecated" in notes


def test_evaluate_exp_is_noted_not_evaluated():
    fx = FixtureResolver({
        "example.org": ["v=spf1 exp=why.example -all"],
    })
    tree = evaluate_spf("example.org", fx)
    assert tree.total_lookups == 0
    assert any("not evaluated" in n for n in tree.root.notes)


def test_evaluate_a_slash_cidr_targets_current_domain():
    fx = FixtureResolver({
        "example.org": {"TXT": ["v=spf1 a/24 -all"], "A": ["192.0.2.1"]},
    })
    tree = evaluate_spf("example.org", fx)
    assert tree.root.children[0].domain == "example.org"
    assert tree.total_voids == 0


def test_evaluate_multiple_spf_at_include_is_an_error():
    fx = FixtureResolver({
        "example.org": ["v=spf1 include:inc.example -all"],
        "inc.example": ["v=spf1 -all", "v=spf1 ~all"],
    })
    tree = evaluate_spf("example.org", fx)
    assert not tree.complete
    assert any("2 SPF records at inc.example" in e for e in tree.errors)


def test_evaluate_unresolved_branch_does_not_crash():
    class Stub:
        def txt(self, name):
            if name == "example.org":
                return ["v=spf1 include:vendor.example -all"]
            raise RuntimeError("boom")

        def a(self, name):
            return []

        def mx(self, name):
            return []

    tree = evaluate_spf("example.org", Stub())
    assert not tree.complete
    assert tree.root.children[0].kind == "unresolved"
    assert "boom" in tree.root.children[0].error


def test_evaluate_no_spf_at_root():
    tree = evaluate_spf("example.org", FixtureResolver({}))
    assert tree.total_lookups == 0
    assert not tree.complete
    assert tree.errors == ["no SPF record found for 'example.org' in the "
                           "available data"]


def test_evaluate_root_record_override():
    tree = evaluate_spf("example.org", FixtureResolver({}),
                        root_record_text="v=spf1 -all")
    assert tree.complete
    assert tree.total_lookups == 0
    bad = evaluate_spf("example.org", FixtureResolver({}),
                       root_record_text=123)
    assert not bad.complete
    assert any("not text" in e for e in bad.errors)


def test_evaluate_node_cap_bounds_huge_records():
    raw = "v=spf1 " + "ip4:192.0.2.1 " * 5000 + "-all"
    tree = evaluate_spf("example.org", FixtureResolver({}),
                        root_record_text=raw)
    assert not tree.complete
    assert any("node cap" in e for e in tree.errors)
    assert len(list(tree.root.walk())) <= 2001


def test_top_contributors_ranked_by_subtree_cost():
    fx = FixtureResolver({
        "example.org": ["v=spf1 include:big.example include:small.example -all"],
        "big.example": ["v=spf1 include:small.example exists:x.example -all"],
        "small.example": ["v=spf1 -all"],
        "x.example": {"A": ["192.0.2.9"]},
    })
    tree = evaluate_spf("example.org", fx)
    contributors = tree.top_contributors()
    assert contributors[0]["term"] == "include:big.example"
    assert contributors[0]["subtree_lookups"] == 3


# -- audit --------------------------------------------------------------------


def test_audit_clean_record():
    assert audit_spf("example.org", ["v=spf1 ip4:192.0.2.1 -all"], None) == []


def test_audit_missing_and_malformed_txt():
    assert codes(audit_spf("example.org", [], None)) == ["SPF_MISSING"]
    # Other apex TXT (site verification and the like) is not a broken SPF
    # record; without an SPF attempt the finding is simply "missing".
    assert codes(audit_spf(
        "example.org", ["google-site-verification=abc123"], None)) == [
        "SPF_MISSING"]
    assert codes(audit_spf("example.org", ["hello"], None)) == ["SPF_MISSING"]
    # A TXT that tried to be SPF but is not usable is malformed.
    assert codes(audit_spf("example.org", ["v=spf10 -all"], None)) == [
        "SPF_MALFORMED"]
    assert codes(audit_spf("example.org", ["V=SPF1 -all"], None)) == [
        "SPF_MALFORMED"]


def test_audit_multiple_records_is_one_finding():
    findings = audit_spf("example.org", ["v=spf1 -all", "v=spf1 ~all"], None)
    assert codes(findings) == ["SPF_MULTIPLE"]


def test_audit_malformed_parse_is_one_finding():
    findings = audit_spf("example.org", ["v=spf1 frobnicate -all"], None)
    assert codes(findings) == ["SPF_MALFORMED"]


def test_audit_all_pass_is_critical():
    findings = audit_spf("example.org", ["v=spf1 +all"], None)
    assert codes(findings) == ["SPF_ALL_PASS"]
    assert findings[0].severity == "CRITICAL"


def test_audit_neutral_softfail_and_no_all():
    assert codes(audit_spf("example.org", ["v=spf1 ?all"], None)) == [
        "SPF_ALL_NEUTRAL"]
    assert codes(audit_spf("example.org", ["v=spf1 ~all"], None)) == [
        "SPF_ALL_SOFTFAIL"]
    assert codes(audit_spf("example.org", ["v=spf1 ip4:192.0.2.1"], None)) == [
        "SPF_NO_ALL"]


def test_audit_redirect_ignores_all_in_same_record():
    findings = audit_spf(
        "example.org", ["v=spf1 +all redirect=other.example"], None)
    assert codes(findings) == ["SPF_REDIRECT"]
    assert findings[0].severity == "INFO"


def test_audit_ptr():
    findings = audit_spf("example.org", ["v=spf1 ptr -all"], None)
    assert codes(findings) == ["SPF_PTR"]


def test_audit_lookup_budget_from_complete_tree_only():
    over = audit_spf("example.org", ["v=spf1 -all"],
                     summary(total_lookups=11,
                             top_contributors=[{
                                 "term": "include:big.example",
                                 "domain": "big.example",
                                 "subtree_lookups": 9,
                                 "subtree_voids": 0,
                             }]))
    assert codes(over) == ["SPF_LOOKUP_BUDGET_EXCEEDED"]
    assert "include:big.example = 9" in over[0].evidence
    near = audit_spf("example.org", ["v=spf1 -all"], summary(total_lookups=8))
    assert codes(near) == ["SPF_LOOKUP_BUDGET_NEAR_LIMIT"]
    under = audit_spf("example.org", ["v=spf1 -all"], summary(total_lookups=7))
    assert under == []
    # An incomplete tree's counted lookups are a floor: a floor already
    # over the limit proves the permerror, while a floor under it (even
    # near it) proves nothing and stays unjudged.
    incomplete_over = audit_spf(
        "example.org", ["v=spf1 -all"],
        summary(total_lookups=99, complete=False))
    assert codes(incomplete_over) == ["SPF_LOOKUP_BUDGET_EXCEEDED"]
    assert "at least 99" in incomplete_over[0].title
    incomplete_near = audit_spf(
        "example.org", ["v=spf1 -all"],
        summary(total_lookups=8, complete=False))
    assert incomplete_near == []


def test_audit_deep_include_chain_over_budget_despite_max_depth():
    # A chain deeper than the evaluator's depth cap stops at 21 counted
    # lookups; receivers permerror at 11, so the audit must not go quiet.
    zone = {"example.org": ["v=spf1 include:d0.example -all"]}
    for i in range(60):
        zone[f"d{i}.example"] = [f"v=spf1 include:d{i + 1}.example -all"]
    zone["d60.example"] = ["v=spf1 -all"]
    tree = evaluate_spf("example.org", FixtureResolver(zone))
    assert not tree.complete
    assert tree.total_lookups > 10
    findings = audit_spf(
        "example.org", zone["example.org"], tree.to_dict())
    assert codes(findings) == ["SPF_LOOKUP_BUDGET_EXCEEDED"]
    assert "at least" in findings[0].title


def test_audit_void_limit_and_cycle():
    voids = audit_spf("example.org", ["v=spf1 -all"], summary(total_voids=3))
    assert codes(voids) == ["SPF_VOID_LIMIT_EXCEEDED"]
    # Counted voids are a floor too: 3 already counted voids permerror
    # however the rest of the tree evaluates; 2 counted does not prove it.
    unknown_voids = audit_spf(
        "example.org", ["v=spf1 -all"],
        summary(total_voids=3, void_complete=False))
    assert codes(unknown_voids) == ["SPF_VOID_LIMIT_EXCEEDED"]
    assert "at least 3" in unknown_voids[0].title
    under_floor = audit_spf(
        "example.org", ["v=spf1 -all"],
        summary(total_voids=2, void_complete=False))
    assert under_floor == []
    cycle = audit_spf(
        "example.org", ["v=spf1 -all"],
        summary(has_cycle=True, complete=False,
                cycle_paths=["a.example -> b.example -> a.example"]))
    assert codes(cycle) == ["SPF_CYCLE"]


def test_audit_tolerates_malformed_contributor_summary():
    findings = audit_spf(
        "example.org", ["v=spf1 -all"],
        summary(total_lookups=11,
                top_contributors=[{"term": "x"}, "junk", 5],
                has_cycle=True, cycle_paths=[1, 2]))
    assert "SPF_LOOKUP_BUDGET_EXCEEDED" in codes(findings)
    assert "SPF_CYCLE" in codes(findings)


def test_audit_unknown_lookup_has_no_findings():
    assert audit_spf("example.org", [], None, unknown=True) == []


def test_audit_wrong_typed_texts_do_not_crash():
    findings = audit_spf("example.org", [123, None], None)
    assert codes(findings) == ["SPF_MISSING"]


def test_resolver_error_type_is_importable():
    # evaluate paths rely on ResolverError for refused live lookups.
    assert isinstance(ResolverError("x"), Exception)
