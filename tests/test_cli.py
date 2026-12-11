"""CLI behaviour: subcommands, formats, exit codes, scope wiring.

Everything runs against fixture files written into tmp_path. No network.
"""

import io
import json
import sys
from pathlib import Path

import pytest

from dmarc_drift import __version__
from dmarc_drift.cli import BANNER, main
from dmarc_drift.posture import build_snapshot
from dmarc_drift.resolver import FixtureResolver

CLEAN_ZONE = {
    "example.org": ["v=spf1 ip4:192.0.2.1 -all"],
    "_dmarc.example.org": [
        "v=DMARC1; p=reject; rua=mailto:dmarc@example.org"],
}

WEAK_ZONE = {
    "example.org": ["v=spf1 include:inc.example -all"],
    "inc.example": ["v=spf1 ip4:192.0.2.1 -all"],
    "_dmarc.example.org": [
        "v=DMARC1; p=quarantine; pct=50; rua=mailto:dmarc@example.org"],
}


def write_fixture(tmp_path, zone, name="zones.json"):
    path = tmp_path / name
    path.write_text(json.dumps(zone), encoding="utf-8")
    return str(path)


def write_snapshot(tmp_path, zone, name, created="2026-01-01T00:00:00+00:00"):
    snapshot = build_snapshot(["example.org"], FixtureResolver(zone),
                              created_at=created)
    path = tmp_path / name
    path.write_text(json.dumps(snapshot), encoding="utf-8")
    return str(path)


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_help_lists_every_subcommand(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--help"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    for word in ("audit", "snapshot", "diff", "gate", "drift", "spf-tree"):
        assert word in out


def test_no_subcommand_is_a_usage_error(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main([])
    assert excinfo.value.code == 2


def test_audit_clean_fixture(capsys, tmp_path):
    fixture = write_fixture(tmp_path, CLEAN_ZONE)
    code = main(["audit", "example.org", "--from-fixture", fixture])
    captured = capsys.readouterr()
    assert code == 0
    assert captured.out.strip() == "No findings across 1 domain(s)."
    # Fixture runs make no network queries, so they print no banner.
    assert BANNER not in captured.err
    assert BANNER not in captured.out


def test_audit_weak_fixture_exits_1_at_medium(capsys, tmp_path):
    fixture = write_fixture(tmp_path, WEAK_ZONE)
    code = main(["audit", "example.org", "--from-fixture", fixture])
    captured = capsys.readouterr()
    assert code == 1
    assert "DMARC_PCT_PARTIAL" in captured.out
    assert "DMARC_POLICY_QUARANTINE" in captured.out


def test_audit_min_severity_changes_exit_code_not_output(capsys, tmp_path):
    fixture = write_fixture(tmp_path, WEAK_ZONE)
    code = main(["audit", "example.org", "--from-fixture", fixture,
                 "--min-severity", "CRITICAL"])
    captured = capsys.readouterr()
    assert code == 0
    assert "DMARC_PCT_PARTIAL" in captured.out


def test_audit_json_output_is_clean_and_complete(capsys, tmp_path):
    fixture = write_fixture(tmp_path, WEAK_ZONE)
    code = main(["audit", "example.org", "--from-fixture", fixture, "--json"])
    captured = capsys.readouterr()
    assert code == 1
    payload = json.loads(captured.out)
    assert payload["tool"] == "dmarc-drift"
    assert payload["source"] == "fixture"
    posture = payload["domains"][0]
    assert posture["domain"] == "example.org"
    found = {f["code"] for f in posture["findings"]}
    assert "DMARC_PCT_PARTIAL" in found
    assert "Authorized use only" not in captured.out


def test_audit_missing_fixture_is_one_clear_error(capsys, tmp_path):
    code = main(["audit", "example.org", "--from-fixture",
                 str(tmp_path / "absent.json")])
    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert "cannot load fixture" in captured.err
    assert "Traceback" not in captured.err


def test_audit_invalid_domain_is_usage_error(capsys, tmp_path):
    fixture = write_fixture(tmp_path, CLEAN_ZONE)
    with pytest.raises(SystemExit) as excinfo:
        main(["audit", "bad_domain!!", "--from-fixture", fixture])
    assert excinfo.value.code == 2


def test_audit_scope_refusal_happens_before_any_lookup(capsys, tmp_path):
    fixture = write_fixture(tmp_path, CLEAN_ZONE)
    code = main(["audit", "example.org", "--from-fixture", fixture,
                 "--allow", "other.org"])
    captured = capsys.readouterr()
    assert code == 2
    assert "outside the authorized scope" in captured.err
    assert captured.out == ""


def test_audit_scope_file_allows_the_domain(capsys, tmp_path):
    fixture = write_fixture(tmp_path, CLEAN_ZONE)
    scope = tmp_path / "scope.txt"
    scope.write_text("# mine\n\nexample.org\n", encoding="utf-8")
    code = main(["audit", "example.org", "--from-fixture", fixture,
                 "--scope", str(scope)])
    assert code == 0
    capsys.readouterr()


def test_audit_missing_scope_file_is_usage_error(capsys, tmp_path):
    fixture = write_fixture(tmp_path, CLEAN_ZONE)
    code = main(["audit", "example.org", "--from-fixture", fixture,
                 "--scope", str(tmp_path / "absent.txt")])
    captured = capsys.readouterr()
    assert code == 2
    assert "scope file" in captured.err


def test_audit_expected_dkim_selector_missing(capsys, tmp_path):
    fixture = write_fixture(tmp_path, CLEAN_ZONE)
    code = main(["audit", "example.org", "--from-fixture", fixture,
                 "--dkim-selector", "ghost"])
    captured = capsys.readouterr()
    assert code == 1
    assert "DKIM_SELECTOR_MISSING" in captured.out


def test_audit_bad_live_bounds_are_usage_errors():
    for flag, value in (("--timeout", "-1"), ("--max-queries", "0"),
                        ("--delay", "-0.5"), ("--timeout", "0"),
                        ("--timeout", "nan"), ("--timeout", "inf"),
                        ("--delay", "nan"), ("--delay", "inf")):
        with pytest.raises(SystemExit) as excinfo:
            main(["audit", "example.org", flag, value])
        assert excinfo.value.code == 2


def test_snapshot_to_stdout_is_pure_json(capsys, tmp_path):
    fixture = write_fixture(tmp_path, CLEAN_ZONE)
    code = main(["snapshot", "example.org", "--from-fixture", fixture])
    captured = capsys.readouterr()
    assert code == 0
    payload = json.loads(captured.out)
    assert payload["tool"] == "dmarc-drift"
    assert payload["schema"] == 1
    assert payload["domains"]["example.org"]["dmarc"]["valid"] is True


def test_snapshot_out_file_keeps_stdout_empty(capsys, tmp_path):
    fixture = write_fixture(tmp_path, CLEAN_ZONE)
    out = tmp_path / "snap.json"
    code = main(["snapshot", "example.org", "--from-fixture", fixture,
                 "--out", str(out)])
    captured = capsys.readouterr()
    assert code == 0
    assert captured.out == ""
    assert "snapshot written to" in captured.err
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["domains"]["example.org"]["spf"]["valid"] is True


def test_snapshot_requires_a_domain(capsys, tmp_path):
    fixture = write_fixture(tmp_path, CLEAN_ZONE)
    with pytest.raises(SystemExit) as excinfo:
        main(["snapshot", "--from-fixture", fixture])
    assert excinfo.value.code == 2


def test_spf_tree_human_output(capsys, tmp_path):
    fixture = write_fixture(tmp_path, WEAK_ZONE)
    code = main(["spf-tree", "example.org", "--from-fixture", fixture])
    captured = capsys.readouterr()
    assert code == 0
    assert "example.org SPF tree (fixture): 1 DNS lookups, 0 void, " \
           "complete=yes" in captured.out
    assert "include:inc.example [inc.example] (+1 lookup)" in captured.out
    assert "top contributors:" in captured.out


def test_spf_tree_json_output(capsys, tmp_path):
    fixture = write_fixture(tmp_path, WEAK_ZONE)
    code = main(["spf-tree", "example.org", "--from-fixture", fixture,
                 "--json"])
    captured = capsys.readouterr()
    assert code == 0
    payload = json.loads(captured.out)
    assert payload["total_lookups"] == 1
    assert payload["permerror_predicted"] is False
    assert payload["tree"]["domain"] == "example.org"


def test_spf_tree_record_override(capsys, tmp_path):
    fixture = write_fixture(tmp_path, {}, name="empty.json")
    code = main(["spf-tree", "example.org", "--from-fixture", fixture,
                 "--record", "v=spf1 -all"])
    captured = capsys.readouterr()
    assert code == 0
    assert "0 DNS lookups" in captured.out


def test_spf_tree_predicted_permerror_exits_1(capsys, tmp_path):
    zone = {"example.org": ["v=spf1 " +
                            "include:a.example " * 1 +
                            "include:b.example include:c.example "
                            "include:d.example include:e.example "
                            "include:f.example include:g.example "
                            "include:h.example include:i.example "
                            "include:j.example include:k.example -all"]}
    for name in "abcdefghijk":
        zone[f"{name}.example"] = ["v=spf1 -all"]
    fixture = write_fixture(tmp_path, zone)
    code = main(["spf-tree", "example.org", "--from-fixture", fixture])
    captured = capsys.readouterr()
    assert code == 1
    assert "11 DNS lookups" in captured.out


def test_diff_identical_snapshots(capsys, tmp_path):
    first = write_snapshot(tmp_path, CLEAN_ZONE, "before.json")
    second = write_snapshot(tmp_path, CLEAN_ZONE, "after.json",
                            created="2026-02-01T00:00:00+00:00")
    code = main(["diff", first, second])
    captured = capsys.readouterr()
    assert code == 0
    assert "No changes between snapshots." in captured.out


def test_diff_and_gate_on_a_policy_downgrade(capsys, tmp_path):
    weakened = dict(CLEAN_ZONE)
    weakened["_dmarc.example.org"] = [
        "v=DMARC1; p=none; rua=mailto:dmarc@example.org"]
    before = write_snapshot(tmp_path, CLEAN_ZONE, "before.json")
    after = write_snapshot(tmp_path, weakened, "after.json",
                           created="2026-02-01T00:00:00+00:00")
    assert main(["diff", before, after]) == 0
    captured = capsys.readouterr()
    assert "DMARC_POLICY_DOWNGRADED" in captured.out
    assert "regressions: 1" in captured.out
    assert main(["diff", before, after, "--fail-on-regression"]) == 1
    capsys.readouterr()
    assert main(["gate", before, after]) == 1
    captured = capsys.readouterr()
    assert "GATE: FAIL" in captured.out


def test_gate_passes_when_regression_is_below_threshold(capsys, tmp_path):
    weakened = dict(CLEAN_ZONE)
    weakened["_dmarc.example.org"] = [
        "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.org"]
    before = write_snapshot(tmp_path, CLEAN_ZONE, "before.json")
    after = write_snapshot(tmp_path, weakened, "after.json",
                           created="2026-02-01T00:00:00+00:00")
    code = main(["gate", before, after, "--min-severity", "HIGH"])
    captured = capsys.readouterr()
    assert code == 0
    assert "GATE: PASS" in captured.out
    assert "DMARC_POLICY_DOWNGRADED" in captured.out


def test_gate_json_payload(capsys, tmp_path):
    weakened = dict(CLEAN_ZONE)
    weakened["_dmarc.example.org"] = [
        "v=DMARC1; p=none; rua=mailto:dmarc@example.org"]
    before = write_snapshot(tmp_path, CLEAN_ZONE, "before.json")
    after = write_snapshot(tmp_path, weakened, "after.json",
                           created="2026-02-01T00:00:00+00:00")
    code = main(["gate", before, after, "--json"])
    captured = capsys.readouterr()
    assert code == 1
    payload = json.loads(captured.out)  # stdout stays pure JSON
    assert "GATE: FAIL" in captured.err
    assert payload["gate_failures"] == 1
    assert payload["changes"][0]["code"] == "DMARC_POLICY_DOWNGRADED"


def test_gate_on_a_broken_snapshot_file_is_usage_error(capsys, tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    good = write_snapshot(tmp_path, CLEAN_ZONE, "good.json")
    code = main(["gate", str(bad), good])
    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert "not valid JSON" in captured.err
    assert "Traceback" not in captured.err


def test_gate_on_a_missing_snapshot_file_is_usage_error(capsys, tmp_path):
    good = write_snapshot(tmp_path, CLEAN_ZONE, "good.json")
    code = main(["gate", str(tmp_path / "absent.json"), good])
    captured = capsys.readouterr()
    assert code == 2
    assert "cannot read snapshot" in captured.err


def test_live_audit_prints_banner_and_diff_gate_do_not(capsys, tmp_path,
                                                       monkeypatch):
    import dmarc_drift.cli as cli

    class FakeLiveResolver:
        def __init__(self, domains, **kwargs):
            self._fx = FixtureResolver(CLEAN_ZONE)

        def txt(self, name):
            return self._fx.txt(name)

        def a(self, name):
            return self._fx.a(name)

        def mx(self, name):
            return self._fx.mx(name)

    monkeypatch.setattr(cli, "LiveResolver", FakeLiveResolver)
    assert main(["audit", "example.org"]) == 0
    captured = capsys.readouterr()
    assert BANNER in captured.err
    assert BANNER not in captured.out

    first = write_snapshot(tmp_path, CLEAN_ZONE, "before.json")
    second = write_snapshot(tmp_path, CLEAN_ZONE, "after.json",
                            created="2026-02-01T00:00:00+00:00")
    assert main(["gate", first, second]) == 0
    captured = capsys.readouterr()
    assert BANNER not in captured.err
    assert BANNER not in captured.out


def test_deeply_nested_inputs_are_usage_errors_not_tracebacks(capsys,
                                                              tmp_path):
    deep = tmp_path / "deep.json"
    deep.write_text("[" * 5000 + "]" * 5000, encoding="utf-8")
    good = write_snapshot(tmp_path, CLEAN_ZONE, "good.json")
    assert main(["gate", str(deep), good]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Traceback" not in captured.err
    assert main(["audit", "example.org", "--from-fixture", str(deep)]) == 2
    captured = capsys.readouterr()
    assert "Traceback" not in captured.err


def test_shipped_example_fixture_matches_the_readme_example(capsys):
    fixture = str(Path(__file__).resolve().parent.parent
                  / "examples" / "zones.json")
    code = main(["spf-tree", "example.org", "--from-fixture", fixture])
    captured = capsys.readouterr()
    assert code == 0
    assert "5 DNS lookups, 0 void, complete=yes" in captured.out
    code = main(["audit", "example.org", "--from-fixture", fixture])
    captured = capsys.readouterr()
    assert code == 1
    assert "DMARC_PCT_PARTIAL" in captured.out


def _cp1252_stream():
    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding="cp1252", errors="strict")
    return raw, stream


def test_unicode_evidence_survives_cp1252_console(monkeypatch, tmp_path):
    # Characters with no cp1252 mapping (CJK, emoji) in record evidence
    # used to raise UnicodeEncodeError and dump a traceback mid-report.
    zone = {
        "example.org": ["v=spf1 -all"],
        "_dmarc.example.org": [
            "v=DMARC1; p=none; rua=mailto:\u4e2d\u6587\U0001f600@example.org"],
    }
    fixture = write_fixture(tmp_path, zone)
    raw_out, out = _cp1252_stream()
    raw_err, err = _cp1252_stream()
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", err)
    code = main(["audit", "example.org", "--from-fixture", fixture])
    out.flush()
    err.flush()
    text = raw_out.getvalue().decode("cp1252")
    assert code == 1
    assert "DMARC_POLICY_NONE" in text
    assert "\\u4e2d" in text
    assert "Traceback" not in text
    assert "Traceback" not in raw_err.getvalue().decode("cp1252")
    # JSON mode stays parseable ASCII on the same console.
    raw_out2, out2 = _cp1252_stream()
    monkeypatch.setattr(sys, "stdout", out2)
    code = main(["audit", "example.org", "--from-fixture", fixture, "--json"])
    out2.flush()
    payload = json.loads(raw_out2.getvalue().decode("cp1252"))
    assert code == 1
    assert payload["domains"][0]["findings"]


class _BrokenPipeStdout:
    def write(self, text):
        raise BrokenPipeError("pipe closed")

    def flush(self):
        raise BrokenPipeError("pipe closed")


def test_broken_pipe_is_quiet_not_a_traceback(monkeypatch, tmp_path):
    # Piping into a reader that closes early (head, Select-Object -First)
    # used to surface as a traceback / exit 120 flush failure at shutdown.
    fixture = write_fixture(tmp_path, WEAK_ZONE)
    monkeypatch.setattr(sys, "stdout", _BrokenPipeStdout())
    assert main(["audit", "example.org", "--from-fixture", fixture]) == 0
