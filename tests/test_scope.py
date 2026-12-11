"""Tests for the scope guard, including the anchoring traps.

All fixtures are synthetic (example.com / RFC 5737 & RFC 3849 ranges).
"""

import pytest

from dmarc_drift.scope import OutOfScopeError, Scope, extract_host, load_scope_file


def test_exact_hostname_matches_itself_only():
    scope = Scope(["example.com"])
    assert scope.is_in_scope("example.com")
    assert scope.is_in_scope("EXAMPLE.COM")
    assert scope.is_in_scope("example.com.")
    assert not scope.is_in_scope("api.example.com")  # no implicit subdomains
    assert not scope.is_in_scope("other.com")


def test_evil_prefix_is_not_in_exact_scope():
    # THE anchoring trap: suffix matching without a label boundary would
    # wrongly accept these.
    scope = Scope(["example.com"])
    assert not scope.is_in_scope("evil-example.com")
    assert not scope.is_in_scope("notexample.com")
    assert not scope.is_in_scope("fakeexample.com")


def test_wildcard_matches_proper_subdomains():
    scope = Scope(["*.example.com"])
    assert scope.is_in_scope("api.example.com")
    assert scope.is_in_scope("deep.api.example.com")
    assert scope.is_in_scope("API.Example.COM.")
    assert not scope.is_in_scope("example.com")  # apex is not a subdomain


def test_wildcard_boundaries_are_anchored():
    scope = Scope(["*.example.com"])
    assert not scope.is_in_scope("evil-example.com")
    assert not scope.is_in_scope("badexample.com")
    assert not scope.is_in_scope("example.com.evil.com")
    assert not scope.is_in_scope("example.org")


def test_ipv4_exact_and_cidr():
    scope = Scope(["192.0.2.10", "198.51.100.0/24"])
    assert scope.is_in_scope("192.0.2.10")
    assert scope.is_in_scope("198.51.100.1")
    assert scope.is_in_scope("198.51.100.254")
    assert not scope.is_in_scope("192.0.2.11")
    assert not scope.is_in_scope("198.51.101.1")


def test_ipv6_exact_and_cidr():
    scope = Scope(["2001:db8::1", "2001:db8:1::/48"])
    assert scope.is_in_scope("2001:db8::1")
    assert scope.is_in_scope("2001:DB8:1:2::5")
    assert not scope.is_in_scope("2001:db8::2")
    assert not scope.is_in_scope("2001:db8:2::1")


def test_ip_versions_do_not_cross_match():
    v4 = Scope(["2001:db8::/32"])
    v6 = Scope(["192.0.2.0/24"])
    assert not v4.is_in_scope("192.0.2.1")
    assert not v6.is_in_scope("2001:db8::1")


def test_urls_reduce_to_host():
    scope = Scope(["*.example.com", "192.0.2.0/24"])
    assert scope.is_in_scope("https://api.example.com:8443/path?q=1")
    assert scope.is_in_scope("http://user:pass@api.example.com/login")
    assert scope.is_in_scope("api.example.com:8080")
    assert scope.is_in_scope("https://192.0.2.9/admin")
    assert not scope.is_in_scope("https://evil-example.com/")
    assert not scope.is_in_scope("https://example.com.evil.com/")


def test_ipv6_url_and_bracketed_host():
    scope = Scope(["2001:db8::/32"])
    assert scope.is_in_scope("https://[2001:db8::5]:443/x")
    assert scope.is_in_scope("[2001:db8::5]:443")
    assert extract_host("https://[2001:db8::5]/x") == "2001:db8::5"


def test_extract_host_variants():
    assert extract_host("Example.COM.") == "example.com"
    assert extract_host("https://user@Host.Example:8443/a") == "host.example"
    assert extract_host("192.0.2.1:80") == "192.0.2.1"
    assert extract_host("") == ""
    assert extract_host("https://") == ""


def test_empty_scope_denies_everything():
    scope = Scope([])
    assert len(scope) == 0
    assert not scope.is_in_scope("example.com")
    assert not scope.is_in_scope("192.0.2.1")


def test_invalid_targets_are_out_of_scope():
    scope = Scope(["*.example.com"])
    assert not scope.is_in_scope("")
    assert not scope.is_in_scope("exa mple.com")
    assert not scope.is_in_scope("example..com")
    assert not scope.is_in_scope("-bad-.example.com")


def test_scope_from_file_ignores_comments_and_blanks(tmp_path):
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text(
        "# lab targets\n\nexample.com\n*.example.com\n192.0.2.0/24 # office\n",
        encoding="utf-8",
    )
    scope = load_scope_file(scope_file)
    assert scope.is_in_scope("example.com")
    assert scope.is_in_scope("api.example.com")
    assert scope.is_in_scope("192.0.2.44")
    assert not scope.is_in_scope("evil-example.com")


def test_scope_from_file_bad_entry_reports_line(tmp_path):
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text("example.com\nnot a host!!\n", encoding="utf-8")
    with pytest.raises(ValueError, match="scope.txt"):
        load_scope_file(scope_file)


def test_cli_style_entries_split_on_commas():
    scope = Scope(["example.com,*.example.com", "192.0.2.0/24,2001:db8::/32"])
    assert scope.is_in_scope("api.example.com")
    assert scope.is_in_scope("2001:db8::9")
    assert len(scope) == 4


@pytest.mark.parametrize(
    "bad",
    ["*example.com", "exam*ple.com", "not a host", "192.0.2.0/99", "999.0.0.1/24"],
)
def test_invalid_scope_entries_raise(bad):
    with pytest.raises(ValueError):
        Scope([bad])


def test_assert_in_scope_raises_out_of_scope():
    scope = Scope(["example.com"])
    scope.assert_in_scope("example.com")  # no raise
    with pytest.raises(OutOfScopeError, match="authorized scope"):
        scope.assert_in_scope("evil-example.com")


def test_contains_and_filter_helpers():
    scope = Scope(["*.example.com"])
    assert "api.example.com" in scope
    assert "evil-example.com" not in scope
    kept = scope.filter_in_scope(["api.example.com", "x.org", "a.example.com"])
    assert kept == ["api.example.com", "a.example.com"]
