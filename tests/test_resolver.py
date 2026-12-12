"""Fixture and live resolver behaviour. No network is touched."""

import pytest

from dmarc_drift.resolver import (
    FixtureResolver,
    LiveResolver,
    ResolverError,
    load_fixture_file,
    parse_zone_text,
)


def test_fixture_resolver_coercions():
    fx = FixtureResolver({
        "a.example": "txt-one",
        "b.example": ["t1", "t2"],
        "c.example": {"TXT": "x", "A": ["192.0.2.1"],
                      "AAAA": ["2001:db8::1"], "MX": "10 mail.example"},
        "d.example": 123,
    })
    assert fx.txt("a.example") == ["txt-one"]
    assert fx.txt("b.example") == ["t1", "t2"]
    assert fx.a("c.example") == ["192.0.2.1"]
    assert fx.aaaa("c.example") == ["2001:db8::1"]
    assert fx.mx("c.example") == ["10 mail.example"]
    assert fx.txt("d.example") == ["123"]
    assert fx.txt("missing.example") == []
    assert fx.has_name("c.example")
    assert not fx.has_name("missing.example")


def test_fixture_resolver_normalizes_names():
    fx = FixtureResolver({"Example.ORG.": ["v=spf1 -all"]})
    assert fx.txt("example.org") == ["v=spf1 -all"]
    assert fx.txt("EXAMPLE.ORG.") == ["v=spf1 -all"]
    assert fx.names() == ["example.org"]


def test_fixture_resolver_tolerates_none_and_wrong_types():
    fx = FixtureResolver({"a.example": None, "b.example": [None, "x"]})
    assert fx.has_name("a.example")
    assert fx.txt("a.example") == []
    assert fx.txt("b.example") == ["", "x"]


def test_fixture_resolver_chases_cname():
    fx = FixtureResolver({
        "alias.example": {"CNAME": ["real.example"]},
        "chain.example": {"CNAME": ["alias.example."]},
        "loop-a.example": {"CNAME": ["loop-b.example"]},
        "loop-b.example": {"CNAME": ["loop-a.example"]},
        "real.example": {
            "TXT": ["v=spf1 -all"],
            "A": ["192.0.2.1"],
            "AAAA": ["2001:db8::1"],
            "MX": ["10 mail.example"],
        },
    })
    assert fx.txt("alias.example") == ["v=spf1 -all"]
    assert fx.a("alias.example") == ["192.0.2.1"]
    assert fx.aaaa("chain.example") == ["2001:db8::1"]
    assert fx.mx("alias.example") == ["10 mail.example"]
    assert fx.txt("loop-a.example") == []
    assert fx.txt("missing.example") == []
    # has_name keeps its plain meaning: the alias name itself is present.
    assert fx.has_name("alias.example")
    assert not fx.has_name("missing.example")


def test_fixture_resolver_direct_data_wins_over_cname():
    fx = FixtureResolver({
        "both.example": {"CNAME": ["real.example"], "TXT": ["direct"]},
        "real.example": {"TXT": ["via cname"]},
    })
    assert fx.txt("both.example") == ["direct"]


def test_load_fixture_json_mapping(tmp_path):
    path = tmp_path / "zones.json"
    path.write_text(
        '{"example.org": {"TXT": ["v=spf1 -all"]}, "n.example": "keep"}',
        encoding="utf-8")
    fx = load_fixture_file(path)
    assert fx.txt("example.org") == ["v=spf1 -all"]
    assert fx.txt("n.example") == ["keep"]


def test_load_fixture_wrapped_and_list_forms(tmp_path):
    wrapped = tmp_path / "wrapped.json"
    wrapped.write_text(
        '{"records": {"example.org": ["v=spf1 -all"]}, "origin": "x"}',
        encoding="utf-8")
    assert load_fixture_file(wrapped).txt("example.org") == ["v=spf1 -all"]

    listed = tmp_path / "list.json"
    listed.write_text(
        '[{"name": "example.org", "type": "TXT", "value": "v=spf1 -all"},'
        ' {"name": "example.org", "type": "A", "data": "192.0.2.1"}]',
        encoding="utf-8")
    fx = load_fixture_file(listed)
    assert fx.txt("example.org") == ["v=spf1 -all"]
    assert fx.a("example.org") == ["192.0.2.1"]


@pytest.mark.parametrize("content", ["{not json", "42", '"just a string"'])
def test_load_fixture_bad_json_is_a_clear_error(tmp_path, content):
    path = tmp_path / "bad.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ResolverError):
        load_fixture_file(path)


def test_load_fixture_scalar_text_is_a_clear_error(tmp_path):
    path = tmp_path / "scalar.txt"
    path.write_text("42", encoding="utf-8")
    with pytest.raises(ResolverError):
        load_fixture_file(path)


def test_load_fixture_deeply_nested_json_is_a_clear_error(tmp_path):
    path = tmp_path / "deep.json"
    path.write_text("[" * 5000 + "]" * 5000, encoding="utf-8")
    with pytest.raises(ResolverError):
        load_fixture_file(path)


def test_load_fixture_invalid_utf8_is_a_resolver_error(tmp_path):
    path = tmp_path / "bad.json"
    path.write_bytes(b"\xff\xfe{}")
    with pytest.raises(ResolverError):
        load_fixture_file(path)


def test_load_fixture_missing_file_raises(tmp_path):
    with pytest.raises(OSError):
        load_fixture_file(tmp_path / "absent.json")


def test_parse_zone_text_subset():
    text = (
        "; a comment\n"
        "$ORIGIN example.org.\n"
        "@ 3600 IN TXT \"v=spf1 \" \"include:inc.example -all\"\n"
        "_dmarc TXT \"v=DMARC1; p=reject; rua=mailto:dmarc@example.org\"\n"
        "mail 600 IN A 192.0.2.10\n"
        "@ MX 10 mail.example.org.\n"
    )
    records = parse_zone_text(text)
    fx = FixtureResolver(records)
    assert fx.txt("example.org") == ["v=spf1 include:inc.example -all"]
    assert fx.txt("_dmarc.example.org") == [
        "v=DMARC1; p=reject; rua=mailto:dmarc@example.org"]
    assert fx.a("mail.example.org") == ["192.0.2.10"]
    assert fx.mx("example.org") == ["10 mail.example.org."]


def test_parse_zone_text_origin_qualifies_dotted_relative_names():
    text = (
        "$ORIGIN example.org.\n"
        "sub.mail TXT \"v=spf1 -all\"\n"
        "absolute.other.example.org. TXT \"v=spf1 ~all\"\n"
    )
    records = parse_zone_text(text)
    fx = FixtureResolver(records)
    assert fx.txt("sub.mail.example.org") == ["v=spf1 -all"]
    assert fx.txt("absolute.other.example.org") == ["v=spf1 ~all"]


def _fake_lookup(calls):
    def lookup(name, rdtype):
        calls.append((name, rdtype))
        return ["v=spf1 -all"]
    return lookup


def test_live_resolver_follows_spf_include_names_for_txt():
    calls = []
    resolver = LiveResolver(["example.org"], lookup_fn=_fake_lookup(calls),
                            delay=0)
    assert resolver.txt("vendor.example") == ["v=spf1 -all"]
    assert resolver.txt("_dmarc.example.org") == ["v=spf1 -all"]
    assert calls == [("vendor.example", "TXT"), ("_dmarc.example.org", "TXT")]


def test_live_resolver_cache_avoids_repeat_queries():
    calls = []
    resolver = LiveResolver(["example.org"], lookup_fn=_fake_lookup(calls),
                            delay=0)
    resolver.txt("vendor.example")
    resolver.txt("vendor.example")
    resolver.txt("VENDOR.example.")
    assert calls == [("vendor.example", "TXT")]
    assert resolver.queries_made == 1


def test_live_resolver_without_follow_only_allows_derived_names():
    calls = []
    resolver = LiveResolver(["example.org"], lookup_fn=_fake_lookup(calls),
                            delay=0, follow_includes=False)
    assert resolver.in_scope_name("sel._domainkey.example.org")
    assert resolver.in_scope_name("_smtp._tls.example.org")
    assert not resolver.in_scope_name("vendor.example")
    assert not resolver.in_scope_name("example.org.evil.example")
    resolver.txt("sel._domainkey.example.org")
    with pytest.raises(ResolverError, match="refusing TXT lookup"):
        resolver.txt("vendor.example")


def test_live_resolver_refuses_invalid_names_and_non_txt():
    resolver = LiveResolver(["example.org"],
                            lookup_fn=_fake_lookup([]), delay=0)
    with pytest.raises(ResolverError, match="valid domain name"):
        resolver.txt("not a host!!")
    with pytest.raises(ResolverError):
        resolver.txt("")
    with pytest.raises(ResolverError, match="TXT queries only"):
        resolver.a("example.org")
    with pytest.raises(ResolverError, match="TXT queries only"):
        resolver.mx("example.org")


def test_live_resolver_query_ceiling():
    calls = []
    resolver = LiveResolver(["example.org"], lookup_fn=_fake_lookup(calls),
                            delay=0, max_queries=1)
    resolver.txt("a.example")
    with pytest.raises(ResolverError, match="ceiling"):
        resolver.txt("b.example")
    assert resolver.queries_made == 1


def test_live_resolver_lookup_fn_may_return_none():
    resolver = LiveResolver(["example.org"],
                            lookup_fn=lambda name, rdtype: None, delay=0)
    assert resolver.txt("example.org") == []
