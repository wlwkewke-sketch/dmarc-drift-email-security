"""Snapshot-history timeline: first-seen regressions across a directory."""

import json

import pytest

from dmarc_drift.cli import main
from dmarc_drift.diff import build_timeline, load_snapshots
from dmarc_drift.posture import build_snapshot
from dmarc_drift.resolver import FixtureResolver

CLEAN = {
    "example.org": ["v=spf1 ip4:192.0.2.1 -all"],
    "_dmarc.example.org": ["v=DMARC1; p=reject; rua=mailto:dmarc@example.org"],
}
WEAK = {
    "example.org": ["v=spf1 ip4:192.0.2.1 -all"],
    "_dmarc.example.org": ["v=DMARC1; p=none; rua=mailto:dmarc@example.org"],
}
WEAKER_SPF = {
    "example.org": ["v=spf1 ip4:192.0.2.1 +all"],
    "_dmarc.example.org": ["v=DMARC1; p=none; rua=mailto:dmarc@example.org"],
}


def write_snapshot(directory, zone, name, created):
    snapshot = build_snapshot(["example.org"], FixtureResolver(zone),
                              created_at=created)
    path = directory / name
    path.write_text(json.dumps(snapshot), encoding="utf-8")
    return path


def history(tmp_path):
    folder = tmp_path / "snaps"
    folder.mkdir()
    write_snapshot(folder, WEAK, "2026-03-01.json", "2026-03-01T00:00:00+00:00")
    write_snapshot(folder, WEAK, "2026-02-01.json", "2026-02-01T00:00:00+00:00")
    write_snapshot(folder, CLEAN, "2026-01-01.json", "2026-01-01T00:00:00+00:00")
    return folder


def test_load_snapshots_sorts_by_created_at_not_filename(tmp_path):
    folder = history(tmp_path)
    loaded = load_snapshots(folder)
    assert [data["created_at"] for _, data in loaded] == [
        "2026-01-01T00:00:00+00:00",
        "2026-02-01T00:00:00+00:00",
        "2026-03-01T00:00:00+00:00",
    ]


def test_timeline_reports_first_snapshot_where_regression_appeared(tmp_path):
    folder = history(tmp_path)
    timeline = build_timeline(load_snapshots(folder))
    codes = [(e["code"], e["first_seen"], e["file"]) for e in timeline["first_seen"]]
    assert ("DMARC_POLICY_DOWNGRADED", "2026-02-01T00:00:00+00:00",
            "2026-02-01.json") in codes
    # Feb -> Mar stays weak, so the regression is not reported twice.
    assert len(timeline["events"]) == 1
    assert timeline["summary"]["snapshots"] == 3


def test_timeline_clean_history_has_no_regressions(tmp_path):
    folder = tmp_path / "snaps"
    folder.mkdir()
    write_snapshot(folder, CLEAN, "a.json", "2026-01-01T00:00:00+00:00")
    write_snapshot(folder, CLEAN, "b.json", "2026-02-01T00:00:00+00:00")
    timeline = build_timeline(load_snapshots(folder))
    assert timeline["events"] == []
    assert timeline["summary"]["highest_regression_severity"] is None


def test_timeline_second_regression_gets_its_own_first_seen(tmp_path):
    folder = tmp_path / "snaps"
    folder.mkdir()
    write_snapshot(folder, CLEAN, "a.json", "2026-01-01T00:00:00+00:00")
    write_snapshot(folder, WEAK, "b.json", "2026-02-01T00:00:00+00:00")
    write_snapshot(folder, WEAKER_SPF, "c.json", "2026-03-01T00:00:00+00:00")
    timeline = build_timeline(load_snapshots(folder))
    by_code = {e["code"]: e for e in timeline["first_seen"]}
    assert by_code["DMARC_POLICY_DOWNGRADED"]["first_seen"] == \
        "2026-02-01T00:00:00+00:00"
    assert by_code["SPF_ALL_DOWNGRADED"]["first_seen"] == \
        "2026-03-01T00:00:00+00:00"
    assert by_code["SPF_ALL_DOWNGRADED"]["old"] == "-"
    assert by_code["SPF_ALL_DOWNGRADED"]["new"] == "+"


def test_drift_cli_exit_codes_and_human_output(capsys, tmp_path):
    folder = tmp_path / "snaps"
    folder.mkdir()
    write_snapshot(folder, CLEAN, "a.json", "2026-01-01T00:00:00+00:00")
    write_snapshot(folder, WEAK, "b.json", "2026-02-01T00:00:00+00:00")
    code = main(["drift", str(folder)])
    captured = capsys.readouterr()
    assert code == 1
    assert "1 regression(s) first seen across 2 snapshots" in captured.out
    assert "DMARC_POLICY_DOWNGRADED" in captured.out
    assert "2026-02-01T00:00:00+00:00" in captured.out

    code = main(["drift", str(folder), "--min-severity", "CRITICAL"])
    assert code == 0
    capsys.readouterr()


def test_drift_cli_json_payload(capsys, tmp_path):
    folder = tmp_path / "snaps"
    folder.mkdir()
    write_snapshot(folder, CLEAN, "a.json", "2026-01-01T00:00:00+00:00")
    write_snapshot(folder, WEAK, "b.json", "2026-02-01T00:00:00+00:00")
    assert main(["drift", str(folder), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["tool"] == "dmarc-drift"
    assert payload["summary"]["regressions"] == 1
    assert payload["first_seen"][0]["previous_file"] == "a.json"
    assert payload["snapshots"][0]["created_at"] == "2026-01-01T00:00:00+00:00"


def test_drift_single_snapshot_is_not_a_failure(capsys, tmp_path):
    folder = tmp_path / "snaps"
    folder.mkdir()
    write_snapshot(folder, WEAK, "a.json", "2026-01-01T00:00:00+00:00")
    assert main(["drift", str(folder)]) == 0
    assert "at least 2" in capsys.readouterr().out


def test_drift_missing_or_empty_directory_is_usage_error(capsys, tmp_path):
    assert main(["drift", str(tmp_path / "absent")]) == 2
    captured = capsys.readouterr()
    assert "snapshot directory not found" in captured.err
    assert "Traceback" not in captured.err

    empty = tmp_path / "empty"
    empty.mkdir()
    assert main(["drift", str(empty)]) == 2
    assert "no .json snapshot files" in capsys.readouterr().err


def test_drift_stray_json_file_fails_loudly(capsys, tmp_path):
    folder = tmp_path / "snaps"
    folder.mkdir()
    write_snapshot(folder, CLEAN, "a.json", "2026-01-01T00:00:00+00:00")
    (folder / "notes.json").write_text('{"hello": 1}', encoding="utf-8")
    assert main(["drift", str(folder)]) == 2
    captured = capsys.readouterr()
    assert "notes.json" in captured.err
    assert "Traceback" not in captured.err


def test_load_snapshots_rejects_a_file_path(tmp_path):
    target = tmp_path / "one.json"
    target.write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError):
        load_snapshots(target)
