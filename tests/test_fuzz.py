"""Property checks for record parsing, snapshot loading and diffing.

Every property feeds garbage or wrong-shaped data to a real entry point
and expects either a parsed result or the documented error for that
entry point. Nothing here touches the network: resolvers are fixtures
built in memory, and files live in fresh temporary directories.
"""

import contextlib
import io
import json
import shutil
import tempfile
from pathlib import Path

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from dmarc_drift.cli import main
from dmarc_drift.diff import diff_snapshots, load_snapshot, load_snapshots
from dmarc_drift.dkim import (
    audit_dkim,
    ed25519_key_bits,
    parse_dkim_record,
    rsa_key_bits,
)
from dmarc_drift.dmarc import (
    POLICIES,
    audit_dmarc,
    is_dmarc_record,
    parse_dmarc_record,
)
from dmarc_drift.findings import SEVERITY_RANK
from dmarc_drift.posture import build_snapshot
from dmarc_drift.resolver import (
    FixtureResolver,
    ResolverError,
    load_fixture_file,
    parse_zone_text,
)
from dmarc_drift.scope import load_scope_file
from dmarc_drift.spf import (
    ALL_RANK,
    audit_spf,
    evaluate_spf,
    parse_spf_record,
    render_tree,
)
from dmarc_drift.suggest import suggested_records

TEXT = st.text(max_size=300)
DIGITS = st.text(alphabet="0123456789", max_size=6000)
_JSON_LEAF = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-1000000, max_value=1000000),
    st.text(max_size=40),
)
JSON_VALUE = st.recursive(
    _JSON_LEAF,
    lambda children: st.one_of(
        st.lists(children, max_size=5),
        st.dictionaries(st.text(max_size=20), children, max_size=5),
    ),
    max_leaves=24,
)


def _assert_finding_shapes(findings):
    for finding in findings:
        assert finding.severity in SEVERITY_RANK
        assert isinstance(finding.code, str) and finding.code
        json.dumps(finding.to_dict(), ensure_ascii=True)


@given(TEXT, TEXT)
@settings(max_examples=150, deadline=None, derandomize=True,
          suppress_health_check=[HealthCheck.too_slow])
def test_dmarc_parser_and_audit_on_arbitrary_text(record_text, apex_text):
    for text in (record_text, apex_text):
        assert isinstance(is_dmarc_record(text), bool)
    parsed = parse_dmarc_record(record_text)
    assert all(isinstance(item, str) for item in parsed.errors)
    assert all(isinstance(item, str) for item in parsed.warnings)
    dumped = json.loads(json.dumps(parsed.to_dict(), ensure_ascii=True))
    assert isinstance(dumped, dict)
    if parsed.valid:
        assert parsed.policy in POLICIES
        assert isinstance(parsed.pct, int)
        assert 0 <= parsed.pct <= 100
    _assert_finding_shapes(
        audit_dmarc("example.org", [record_text], [apex_text]))


@given(DIGITS)
@settings(max_examples=150, deadline=None, derandomize=True,
          suppress_health_check=[HealthCheck.too_slow])
def test_long_digit_fields_do_not_crash(digits):
    # RFC 7489: pct is 1*3DIGIT between 0 and 100 inclusive, ri is
    # 1*10DIGIT and an unsigned 32-bit integer. Leading zeros count
    # toward the digit limits, so the outcome is exact, not a range.
    pct = parse_dmarc_record(f"v=DMARC1; p=reject; pct={digits}")
    assert all(isinstance(item, str) for item in pct.errors)
    pct_ok = bool(digits) and len(digits) <= 3 and int(digits) <= 100
    assert pct.valid == pct_ok
    if pct_ok:
        assert pct.pct == int(digits)
    ri = parse_dmarc_record(f"v=DMARC1; p=reject; ri={digits}")
    assert all(isinstance(item, str) for item in ri.errors)
    ri_ok = bool(digits) and len(digits) <= 10 and int(digits) <= 4294967295
    assert ri.valid == ri_ok
    if ri_ok:
        assert ri.tags["ri"] == int(digits)
    stripped = digits.lstrip("0") or "0"
    cidr_ok = bool(digits) and len(stripped) <= 3 and int(stripped) <= 32
    for raw in (
        f"v=spf1 ip4:192.0.2.1/{digits} -all",
        f"v=spf1 a:example.org/{digits} -all",
        f"v=spf1 a/{digits} -all",
    ):
        parsed = parse_spf_record(raw)
        assert all(isinstance(item, str) for item in parsed.errors)
        assert parsed.valid == cidr_ok
    old = {"domains": {"example.org": {
        "dmarc": {"valid": True, "tags": {"p": "reject", "pct": 100}}}}}
    new = {"domains": {"example.org": {
        "dmarc": {"valid": True, "tags": {"p": "reject", "pct": digits}}}}}
    result = diff_snapshots(old, new)
    assert isinstance(result["changes"], list)
    json.dumps(result, ensure_ascii=True)


@given(TEXT, TEXT)
@settings(max_examples=150, deadline=None, derandomize=True,
          suppress_health_check=[HealthCheck.too_slow])
def test_spf_parser_evaluator_and_audit_on_arbitrary_text(root_text, inc_text):
    parsed = parse_spf_record(root_text)
    assert all(isinstance(item, str) for item in parsed.errors)
    json.dumps(parsed.to_dict(), ensure_ascii=True)
    if parsed.valid:
        assert parsed.all_qualifier is None or parsed.all_qualifier in ALL_RANK
    resolver = FixtureResolver({
        "example.org": [root_text],
        "inc.example": [inc_text],
        "a.example": [inc_text],
    })
    tree = evaluate_spf("example.org", resolver)
    assert tree.total_lookups >= 0
    assert tree.total_voids >= 0
    json.dumps(tree.to_dict(), ensure_ascii=True)
    assert all(isinstance(line, str) for line in render_tree(tree.root))
    _assert_finding_shapes(
        audit_spf("example.org", [root_text], tree.to_dict()))


@given(TEXT, st.binary(max_size=1024))
@settings(max_examples=150, deadline=None, derandomize=True,
          suppress_health_check=[HealthCheck.too_slow])
def test_dkim_parser_der_and_audit_on_arbitrary_input(text, data):
    record = parse_dkim_record("sel", [text])
    assert all(isinstance(item, str) for item in record.errors)
    json.dumps(record.to_dict(), ensure_ascii=True)
    if record.key_bits is not None:
        assert isinstance(record.key_bits, int)
        assert record.key_bits >= 0
    for bits in (rsa_key_bits(data), ed25519_key_bits(data)):
        assert bits is None or (isinstance(bits, int) and bits >= 0)
    _assert_finding_shapes(
        audit_dkim("example.org", "sel", record, expected=True))


@given(TEXT)
@settings(max_examples=150, deadline=None, derandomize=True,
          suppress_health_check=[HealthCheck.too_slow])
def test_zone_text_parser_on_arbitrary_text(text):
    records = parse_zone_text(text)
    assert isinstance(records, dict)
    resolver = FixtureResolver(records)
    assert resolver.names() == sorted(resolver.names())
    for name in resolver.names():
        assert all(isinstance(item, str) for item in resolver.txt(name))


@given(st.binary(max_size=4096), st.sampled_from([".json", ".txt"]))
@settings(max_examples=150, deadline=None, derandomize=True,
          suppress_health_check=[HealthCheck.too_slow])
def test_fixture_and_snapshot_loaders_on_arbitrary_bytes(data, suffix):
    with tempfile.TemporaryDirectory() as root:
        tmp_path = Path(root)
        fixture_path = tmp_path / f"fixture{suffix}"
        fixture_path.write_bytes(data)
        try:
            resolver = load_fixture_file(fixture_path)
        except ResolverError:
            pass
        else:
            assert resolver.names() == sorted(resolver.names())
        snapshot_path = tmp_path / "snapshot.json"
        snapshot_path.write_bytes(data)
        try:
            snapshot = load_snapshot(snapshot_path)
        except ValueError as exc:
            assert type(exc) is ValueError
        else:
            assert isinstance(snapshot, dict)
            assert isinstance(snapshot["domains"], dict)


@given(st.binary(max_size=512))
@settings(max_examples=150, deadline=None, derandomize=True,
          suppress_health_check=[HealthCheck.too_slow])
def test_scope_file_on_arbitrary_bytes(data):
    with tempfile.TemporaryDirectory() as root:
        path = Path(root) / "scope.txt"
        path.write_bytes(data)
        try:
            scope = load_scope_file(path)
        except ValueError as exc:
            assert type(exc) is ValueError
        else:
            assert all(isinstance(entry, str) for entry in scope.entries)
            assert scope.is_in_scope("example.org") in (True, False)


@given(st.integers(min_value=1, max_value=9999),
       st.integers(min_value=1, max_value=9999))
@settings(max_examples=150, deadline=None, derandomize=True,
          suppress_health_check=[HealthCheck.too_slow])
def test_load_snapshots_sorts_by_created_at_year(year_a, year_b):
    with tempfile.TemporaryDirectory() as root:
        folder = Path(root) / "snaps"
        shutil.rmtree(folder, ignore_errors=True)
        folder.mkdir()
        stamps = {
            "a.json": f"{year_a:04d}-01-01T00:00:00+00:00",
            "b.json": f"{year_b:04d}-01-01T00:00:00+00:00",
        }
        for name, stamp in stamps.items():
            payload = {"schema": 1, "domains": {}, "created_at": stamp}
            (folder / name).write_text(json.dumps(payload), encoding="utf-8")
        loaded = load_snapshots(folder)
        assert [d["created_at"] for _, d in loaded] == sorted(stamps.values())


@given(JSON_VALUE, JSON_VALUE)
@settings(max_examples=150, deadline=None, derandomize=True,
          suppress_health_check=[HealthCheck.too_slow])
def test_diff_snapshots_on_arbitrary_json_postures(old_posture, new_posture):
    old = {"domains": {"example.org": old_posture}}
    new = {"domains": {"example.org": new_posture}}
    result = diff_snapshots(old, new)
    changes = result["changes"]
    assert isinstance(changes, list)
    assert result["summary"]["regressions"] == sum(
        1 for c in changes if c["kind"] == "regression")
    assert result["summary"]["improvements"] == sum(
        1 for c in changes if c["kind"] == "improvement")
    assert result["summary"]["changes"] == sum(
        1 for c in changes if c["kind"] == "change")
    for change in changes:
        assert change["kind"] in {"regression", "improvement", "change"}
        assert change["severity"] in SEVERITY_RANK
    json.dumps(result, ensure_ascii=True)


@given(JSON_VALUE, JSON_VALUE)
@settings(max_examples=150, deadline=None, derandomize=True,
          suppress_health_check=[HealthCheck.too_slow])
def test_diff_snapshots_rejects_non_snapshot_shapes(old, new):
    try:
        result = diff_snapshots(old, new)
    except ValueError as exc:
        assert type(exc) is ValueError
    else:
        assert isinstance(result["changes"], list)


@given(TEXT, TEXT)
@settings(max_examples=150, deadline=None, derandomize=True,
          suppress_health_check=[HealthCheck.too_slow])
def test_diff_of_built_snapshot_with_itself_is_empty(spf_text, dmarc_text):
    zone = {
        "example.org": [spf_text],
        "_dmarc.example.org": [dmarc_text],
    }
    stamp = "2026-01-01T00:00:00+00:00"
    first = build_snapshot(["example.org"], FixtureResolver(zone),
                           created_at=stamp)
    second = build_snapshot(["example.org"], FixtureResolver(zone),
                            created_at=stamp)
    assert diff_snapshots(first, second)["changes"] == []


@given(JSON_VALUE)
@settings(max_examples=150, deadline=None, derandomize=True,
          suppress_health_check=[HealthCheck.too_slow])
def test_suggested_records_on_arbitrary_json(value):
    result = suggested_records(value)
    assert isinstance(result, list)
    for entry in result:
        assert isinstance(entry, dict)
        assert isinstance(entry["name"], str)
        assert isinstance(entry["record"], str)
        assert isinstance(entry["fixes"], list)
        assert all(isinstance(code, str) for code in entry["fixes"])


def _run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


@given(st.binary(max_size=512))
@settings(max_examples=150, deadline=None, derandomize=True,
          suppress_health_check=[HealthCheck.too_slow])
def test_cli_on_arbitrary_file_bytes_without_traceback(data):
    # The bytes are the whole file: no fixed invalid prefix decides the
    # outcome before the data is ever read. The expected exit
    # code comes from the loader each command uses, re-run on the same
    # bytes, so a valid snapshot/fixture must take the success path.
    with tempfile.TemporaryDirectory() as root:
        tmp_path = Path(root)
        old_path = tmp_path / "old.json"
        new_path = tmp_path / "new.json"
        old_path.write_bytes(data)
        new_path.write_bytes(data)
        try:
            load_snapshot(old_path)
        except ValueError:
            gate_code = 2
        else:
            gate_code = 0  # identical snapshots diff to no changes
        code, out, err = _run_cli(["gate", str(old_path), str(new_path)])
        assert code == gate_code
        assert "Traceback" not in err
        if gate_code == 2:
            assert out == ""

        fixture_path = tmp_path / "zones.json"
        fixture_path.write_bytes(data)
        try:
            load_fixture_file(fixture_path)
        except ResolverError:
            fixture_code = 2
        else:
            fixture_code = None
        code, out, err = _run_cli(
            ["audit", "example.org", "--from-fixture", str(fixture_path)])
        assert "Traceback" not in err
        if fixture_code == 2:
            assert code == 2
            assert out == ""
        else:
            assert code in (0, 1)

        folder = tmp_path / "snaps"
        folder.mkdir()
        (folder / "bad.json").write_bytes(data)
        try:
            load_snapshots(folder)
        except ValueError:
            drift_code = 2
        else:
            drift_code = 0  # a single snapshot has no pair to compare
        code, out, err = _run_cli(["drift", str(folder)])
        assert code == drift_code
        assert "Traceback" not in err
        if drift_code == 2:
            assert out == ""
