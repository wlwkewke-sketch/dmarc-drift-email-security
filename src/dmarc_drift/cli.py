"""Command-line interface: audit, snapshot, diff, gate, drift and spf-tree.

Exit codes: 0 = clean / no gating failure, 1 = findings or regressions at
or above the selected threshold (command-dependent), 2 = usage error.
Live runs print the banner to stderr so stdout stays parseable; fixture
runs and diff/gate print no banner.
"""

from __future__ import annotations

import argparse
import errno
import json
import math
import os
import re
import sys
from collections.abc import Sequence
from pathlib import Path

from dmarc_drift import __version__
from dmarc_drift.diff import build_timeline, diff_snapshots, load_snapshot, load_snapshots
from dmarc_drift.findings import SEVERITIES, SEVERITY_RANK, severity_at_least
from dmarc_drift.output import format_json, format_table
from dmarc_drift.posture import build_domain_posture, build_snapshot
from dmarc_drift.resolver import LiveResolver, ResolverError, load_fixture_file
from dmarc_drift.scope import Scope, normalize_host
from dmarc_drift.spf import evaluate_spf, render_tree
from dmarc_drift.suggest import suggested_records

BANNER = (
    "Authorized use only: only test targets you own or have explicit "
    "permission to test."
)

_DOMAIN_RE = re.compile(r"^[a-z0-9_-]+(\.[a-z0-9_-]+)*$")


class _UsageError(Exception):
    """A user input problem: print one clear line on stderr, exit 2."""


def _domain_type(value: str) -> str:
    normalized = normalize_host(value)
    if not normalized or len(normalized) > 253 or not _DOMAIN_RE.match(normalized):
        raise argparse.ArgumentTypeError(f"invalid domain: {value!r}")
    return normalized


def _selector_type(value: str) -> str:
    normalized = normalize_host(value)
    if not normalized or not _DOMAIN_RE.match(normalized):
        raise argparse.ArgumentTypeError(f"invalid DKIM selector: {value!r}")
    return normalized


def _bound_type(kind: str, positive: bool = False):
    def convert(value: str) -> float | int:
        try:
            number = float(value) if kind == "float" else int(value)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(f"invalid number: {value!r}") from exc
        if kind == "float" and not math.isfinite(number):
            raise argparse.ArgumentTypeError("value must be a finite number")
        if positive and number <= 0:
            raise argparse.ArgumentTypeError("value must be positive")
        if not positive and kind == "float" and number < 0:
            raise argparse.ArgumentTypeError("value must not be negative")
        if kind == "int" and number < 1:
            raise argparse.ArgumentTypeError("value must be at least 1")
        return number

    return convert


def _add_resolver_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--from-fixture", metavar="FILE", default=None,
        help="read DNS records from a JSON mapping or zone-like text file "
             "instead of live DNS (offline, no network)",
    )
    parser.add_argument(
        "--scope", dest="scope_files", action="append", metavar="FILE",
        default=[],
        help="scope allow-list file, one entry per line; may be repeated. "
             "When given, every named domain must be in scope",
    )
    parser.add_argument(
        "--allow", action="append", metavar="ENTRY", default=[],
        help="single scope entry (hostname or *.domain); may be repeated "
             "or comma-separated",
    )
    parser.add_argument(
        "--timeout", type=_bound_type("float", positive=True), default=5.0,
        metavar="SECONDS",
        help="per-query DNS timeout in live mode (default: 5.0)",
    )
    parser.add_argument(
        "--delay", type=_bound_type("float"), default=0.2, metavar="SECONDS",
        help="delay between live DNS queries (default: 0.2)",
    )
    parser.add_argument(
        "--max-queries", type=_bound_type("int"), default=500, metavar="N",
        help="hard cap on live DNS queries per run (default: 500)",
    )
    parser.add_argument(
        "--json", dest="json_output", action="store_true",
        help="emit JSON on stdout instead of a human-readable report",
    )


def _add_selector_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--dkim-selector", dest="dkim_selectors", action="append",
        type=_selector_type, metavar="SELECTOR", default=[],
        help="DKIM selector to check (for example google); may be repeated. "
             "In fixture mode, selectors found in the data are checked too",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dmarc-drift",
        description=(
            "Snapshot email-authentication DNS posture (DMARC, SPF with "
            "include-chain lookup counts, DKIM selectors, MTA-STS, TLS-RPT) "
            "per domain, diff snapshots, and fail CI when the posture "
            "regresses."
        ),
        epilog=(
            "Examples:\n"
            "  dmarc-drift audit example.org --from-fixture zones.json\n"
            "  dmarc-drift snapshot example.org --from-fixture zones.json "
            "--out before.json\n"
            "  dmarc-drift gate before.json after.json\n"
            "  dmarc-drift drift snapshots/\n"
            "  dmarc-drift audit example.org --from-fixture zones.json "
            "--suggest-fix\n"
            "  dmarc-drift spf-tree example.org --from-fixture zones.json\n"
            "Exit codes: 0 = clean, 1 = findings/regressions at or above "
            "the threshold, 2 = usage error. Without --from-fixture the "
            "tool queries live DNS (TXT only) for the domains named on the "
            "command line; --scope/--allow optionally restrict them further."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}",
        help="show the tool version and exit",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    audit = subparsers.add_parser(
        "audit",
        help="audit domains now and print findings",
        description="Build the current posture for each domain and print "
                    "findings. Exits 1 when a finding is at or above "
                    "--min-severity (default MEDIUM).",
    )
    _add_resolver_args(audit)
    _add_selector_arg(audit)
    audit.add_argument(
        "--min-severity", choices=SEVERITIES, default="MEDIUM", metavar="LEVEL",
        help="lowest severity that makes the exit code 1 "
             "(INFO, LOW, MEDIUM, HIGH, CRITICAL; default: MEDIUM)",
    )
    audit.add_argument(
        "--suggest-fix", action="store_true",
        help="also print a corrected TXT record per affected name, built "
             "from the parsed record (a starting point to check before "
             "publishing, not an automatic change)",
    )
    audit.add_argument(
        "domains", nargs="+", type=_domain_type, metavar="DOMAIN",
        help="domain(s) to audit, for example example.org",
    )
    audit.set_defaults(handler=_cmd_audit)

    snapshot = subparsers.add_parser(
        "snapshot",
        help="write a JSON posture snapshot for later diffing",
        description="Build a snapshot of the named domains and write it as "
                    "JSON to stdout (or --out FILE). A snapshot is data "
                    "collection only: it exits 0 even when the posture has "
                    "findings.",
    )
    _add_resolver_args(snapshot)
    _add_selector_arg(snapshot)
    snapshot.add_argument(
        "--out", metavar="FILE", default=None,
        help="write the snapshot JSON to FILE instead of stdout",
    )
    snapshot.add_argument(
        "domains", nargs="+", type=_domain_type, metavar="DOMAIN",
        help="domain(s) to snapshot",
    )
    snapshot.set_defaults(handler=_cmd_snapshot)

    for name, help_text, failing in (
        ("diff", "compare two snapshots and list changes", False),
        ("gate", "compare two snapshots and fail on regressions", True),
    ):
        sub = subparsers.add_parser(
            name,
            help=help_text,
            description="Compare an older snapshot (OLD) with a newer one "
                        "(NEW) using named regression rules. "
                        + ("Exits 1 when a regression is at or above "
                           "--min-severity." if failing else
                           "Exits 0 unless --fail-on-regression is given."),
        )
        sub.add_argument(
            "--json", dest="json_output", action="store_true",
            help="emit JSON on stdout instead of a human-readable report",
        )
        sub.add_argument(
            "--min-severity", choices=SEVERITIES, default="LOW",
            metavar="LEVEL",
            help="lowest regression severity that fails the gate "
                 "(default: LOW)",
        )
        if not failing:
            sub.add_argument(
                "--fail-on-regression", action="store_true",
                help="exit 1 when a regression at or above --min-severity "
                     "is present (the gate behaviour)",
            )
        sub.add_argument("old", metavar="OLD_SNAPSHOT",
                         help="older snapshot JSON file")
        sub.add_argument("new", metavar="NEW_SNAPSHOT",
                         help="newer snapshot JSON file")
        sub.set_defaults(handler=_cmd_diff, gate=failing)

    drift = subparsers.add_parser(
        "drift",
        help="show when each regression first appeared across a snapshot history",
        description="Load every .json snapshot in DIR (oldest first by the "
                    "created_at inside each file), diff consecutive pairs, "
                    "and report the first snapshot in which each "
                    "regression appeared. Exits 1 when a regression at or "
                    "above --min-severity appears anywhere in the history.",
    )
    drift.add_argument(
        "--json", dest="json_output", action="store_true",
        help="emit JSON on stdout instead of a human-readable report",
    )
    drift.add_argument(
        "--min-severity", choices=SEVERITIES, default="LOW", metavar="LEVEL",
        help="lowest regression severity that makes the exit code 1 "
             "(default: LOW)",
    )
    drift.add_argument(
        "directory", metavar="DIR",
        help="directory holding dated snapshot .json files",
    )
    drift.set_defaults(handler=_cmd_drift)

    tree = subparsers.add_parser(
        "spf-tree",
        help="explain one SPF record as an include tree with lookup costs",
        description="Expand the SPF policy for a domain into a tree showing "
                    "which include:/redirect= branches consume the RFC 7208 "
                    "10-lookup budget. Exits 1 when the tree predicts a "
                    "permerror (over budget, over the void limit, a cycle, "
                    "or parse errors).",
    )
    _add_resolver_args(tree)
    tree.add_argument(
        "--record", metavar="TEXT", default=None,
        help="use this SPF record text for the root domain instead of "
             "looking it up (includes still resolve normally)",
    )
    tree.add_argument(
        "domain", type=_domain_type, metavar="DOMAIN",
        help="domain whose SPF record to explain",
    )
    tree.set_defaults(handler=_cmd_spf_tree)
    return parser


def _read_scope_entries(args) -> list[str]:
    entries: list[str] = list(args.allow)
    for scope_file in args.scope_files:
        try:
            lines = Path(scope_file).read_text(
                encoding="utf-8", errors="replace"
            ).splitlines()
        except (OSError, UnicodeError) as exc:
            raise _UsageError(f"cannot read scope file: {exc}") from exc
        for line in lines:
            entry = line.split("#", 1)[0].strip()
            if entry:
                entries.append(entry)
    return entries


def _enforce_scope(args, domains: list[str]) -> None:
    entries = _read_scope_entries(args)
    if not entries:
        return
    try:
        scope = Scope(entries)
    except ValueError as exc:
        raise _UsageError(str(exc)) from exc
    for domain in domains:
        if not scope.is_in_scope(domain):
            raise _UsageError(
                f"domain {domain!r} is outside the authorized scope; "
                "refusing to run"
            )


def _make_resolver(args, domains: list[str]):
    """Return (resolver, source) for fixture or live mode."""
    if args.from_fixture:
        try:
            return load_fixture_file(args.from_fixture), "fixture"
        except (OSError, UnicodeError, ResolverError, ValueError) as exc:
            raise _UsageError(f"cannot load fixture: {exc}") from exc
    # Only live runs touch the network, so only they print the banner.
    print(BANNER, file=sys.stderr)
    return (
        LiveResolver(
            domains,
            timeout=args.timeout,
            delay=args.delay,
            max_queries=args.max_queries,
        ),
        "live",
    )


def _cmd_audit(args) -> int:
    domains: list[str] = list(dict.fromkeys(args.domains))
    _enforce_scope(args, domains)
    resolver, source = _make_resolver(args, domains)
    postures = [
        build_domain_posture(d, resolver, selectors=list(args.dkim_selectors))
        for d in domains
    ]
    flat = [
        (posture["domain"], finding)
        for posture in postures
        for finding in posture["findings"]
    ]
    flat.sort(
        key=lambda item: (
            -SEVERITY_RANK.get(item[1]["severity"], -1),
            item[0], item[1]["code"],
        )
    )
    at_threshold = [
        item for item in flat
        if severity_at_least(item[1]["severity"], args.min_severity)
    ]
    failing = bool(at_threshold)

    suggestions = {}
    if args.suggest_fix:
        for posture in postures:
            suggestions[posture["domain"]] = suggested_records(posture)

    if args.json_output:
        domains_payload = []
        for posture in postures:
            if args.suggest_fix:
                copy = dict(posture)
                copy["suggested_fixes"] = suggestions.get(posture["domain"], [])
                domains_payload.append(copy)
            else:
                domains_payload.append(posture)
        payload = {
            "tool": "dmarc-drift",
            "version": __version__,
            "source": source,
            "domains": domains_payload,
        }
        print(format_json(payload))
    else:
        if flat:
            print(
                f"{len(flat)} finding(s) need attention "
                f"({len(at_threshold)} at or above {args.min_severity}) "
                f"across {len(postures)} domain(s):"
            )
            for domain, finding in flat:
                print(
                    f"{domain} {finding['severity']} {finding['code']}: "
                    f"{finding['title']}"
                )
                if finding.get("why"):
                    print(f"  WHY: {finding['why']}")
                if finding.get("evidence"):
                    print(f"  EVIDENCE: {finding['evidence']}")
                if finding.get("remediation"):
                    print(f"  NEXT STEP: {finding['remediation']}")
        else:
            print(f"No findings across {len(postures)} domain(s).")
        if args.suggest_fix:
            all_suggestions = [
                entry
                for domain in domains
                for entry in suggestions.get(domain, [])
            ]
            if all_suggestions:
                print()
                print(
                    "Suggested records (starting points: check before "
                    "publishing):"
                )
                for entry in all_suggestions:
                    print(f"{entry['name']} TXT: {entry['record']}")
                    print(f"  fixes: {', '.join(entry['fixes'])}")
                    if entry.get("note"):
                        print(f"  note: {entry['note']}")
            else:
                print("No suggested records for these findings.")
    return 1 if failing else 0


def _cmd_snapshot(args) -> int:
    domains: list[str] = list(dict.fromkeys(args.domains))
    _enforce_scope(args, domains)
    resolver, source = _make_resolver(args, domains)
    snapshot = build_snapshot(
        domains, resolver, selectors=list(args.dkim_selectors), source=source
    )
    text = json.dumps(snapshot, indent=2, sort_keys=True, ensure_ascii=True)
    if args.out:
        try:
            Path(args.out).write_text(
                text + "\n", encoding="utf-8", newline="\n")
        except OSError as exc:
            raise _UsageError(f"cannot write snapshot: {exc}") from exc
        print(
            f"snapshot written to {args.out} ({len(snapshot['domains'])} "
            "domain(s))",
            file=sys.stderr,
        )
    else:
        sys.stdout.write(text + "\n")
    return 0


def _cmd_diff(args) -> int:
    try:
        old = load_snapshot(args.old)
        new = load_snapshot(args.new)
        result = diff_snapshots(old, new)
    except ValueError as exc:
        raise _UsageError(str(exc)) from exc
    failures = [
        c for c in result["changes"]
        if c["kind"] == "regression"
        and severity_at_least(c["severity"], args.min_severity)
    ]
    fail_flag = bool(getattr(args, "gate", False)
                     or getattr(args, "fail_on_regression", False))
    failing = fail_flag and bool(failures)
    if args.json_output:
        payload = {
            "tool": "dmarc-drift",
            "version": __version__,
            "old": str(args.old),
            "new": str(args.new),
            "min_severity": args.min_severity,
            "gate_failures": len(failures),
            **result,
        }
        print(format_json(payload))
    elif result["changes"]:
        rows = [
            [c["domain"], c["kind"], c["severity"], c["code"], c["message"]]
            for c in result["changes"]
        ]
        print(format_table(["DOMAIN", "KIND", "SEVERITY", "CODE", "DETAIL"], rows))
        summary = result["summary"]
        print(
            f"regressions: {summary['regressions']} "
            f"improvements: {summary['improvements']} "
            f"changes: {summary['changes']}"
        )
    else:
        print("No changes between snapshots.")
    if fail_flag:
        verdict = (
            f"GATE: FAIL ({len(failures)} regression(s) at or above "
            f"{args.min_severity})"
            if failures else
            f"GATE: PASS (no regressions at or above {args.min_severity})"
        )
        # The verdict is commentary, not data: keep stdout pure JSON.
        print(verdict, file=sys.stderr if args.json_output else sys.stdout)
    return 1 if failing else 0


def _cmd_drift(args) -> int:
    try:
        loaded = load_snapshots(args.directory)
        timeline = build_timeline(loaded)
    except ValueError as exc:
        raise _UsageError(str(exc)) from exc
    events = timeline["events"]
    failing_events = [
        e for e in events
        if severity_at_least(e["severity"], args.min_severity)
    ]
    if args.json_output:
        payload = {
            "tool": "dmarc-drift",
            "version": __version__,
            "directory": str(args.directory),
            "min_severity": args.min_severity,
            **timeline,
        }
        print(format_json(payload))
    elif len(loaded) < 2:
        print(
            f"{len(loaded)} snapshot(s) in {args.directory}; at least 2 "
            "are needed to spot a regression."
        )
    elif timeline["first_seen"]:
        first = timeline["snapshots"][0]
        last = timeline["snapshots"][-1]
        print(
            f"{len(timeline['first_seen'])} regression(s) first seen across "
            f"{len(loaded)} snapshots "
            f"({first['created_at'] or first['file']} -> "
            f"{last['created_at'] or last['file']}):"
        )
        rows = [
            [
                e["first_seen"], e["domain"], e["severity"], e["code"],
                e["message"],
            ]
            for e in timeline["first_seen"]
        ]
        print(format_table(
            ["FIRST SEEN", "DOMAIN", "SEVERITY", "CODE", "DETAIL"], rows))
        if len(events) > len(timeline["first_seen"]):
            print(
                f"({len(events)} regression events in total when "
                "repeats after a fix are counted)"
            )
    else:
        print(
            f"No regressions across {len(loaded)} snapshots "
            f"in {args.directory}."
        )
    return 1 if failing_events else 0


def _cmd_spf_tree(args) -> int:
    domain: str = args.domain
    _enforce_scope(args, [domain])
    resolver, source = _make_resolver(args, [domain])
    tree = evaluate_spf(domain, resolver, root_record_text=args.record)
    if args.json_output:
        payload = {"tool": "dmarc-drift", "version": __version__, "source": source}
        payload.update(tree.to_dict())
        print(format_json(payload))
    else:
        header = (
            f"{domain} SPF tree ({source}): {tree.total_lookups} DNS "
            f"lookups, {tree.total_voids} void, "
            f"complete={'yes' if tree.complete else 'no'}"
        )
        print(header)
        for line in render_tree(tree.root):
            print(line)
        for path in tree.cycle_paths:
            print(f"cycle: {path}")
        for error in tree.errors:
            print(f"error: {error}")
        contributors = tree.top_contributors()
        if contributors:
            print("top contributors:")
            for item in contributors:
                print(
                    f"  {item['term']} = {item['subtree_lookups']} "
                    f"lookups ({item['subtree_voids']} void)"
                )
        if not tree.complete:
            print(
                "note: evaluation is incomplete; counts cover only the "
                "data available to this run"
            )
    return 1 if tree.permerror_predicted else 0


def _safe_output() -> None:
    # Evidence strings come from DNS records and can hold characters a
    # cp1252 (or similar) console cannot encode. Escaping instead of
    # raising keeps one bad record from turning a report into a traceback.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, OSError, ValueError):
            pass


def _silence_stdout() -> None:
    # Point stdout at the null device so interpreter shutdown does not
    # raise a second BrokenPipeError while flushing a closed pipe.
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
        sys.stdout.flush()
    except (AttributeError, OSError, ValueError):
        pass


def _flush_stdout() -> bool:
    """Flush stdout; return True when the downstream pipe is gone."""
    try:
        sys.stdout.flush()
        return False
    except OSError as exc:
        # A closed downstream pipe can surface at flush time as EINVAL
        # on Windows instead of EPIPE; both mean the reader went away.
        if exc.errno not in (errno.EPIPE, errno.EINVAL):
            raise
        _silence_stdout()
        return True


def main(argv: Sequence[str] | None = None) -> int:
    _safe_output()
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
        code = int(args.handler(args))
    except _UsageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        code = 2
    except RecursionError:
        print("error: input is nested too deeply", file=sys.stderr)
        code = 2
    except UnicodeEncodeError:
        try:
            print(
                "error: output contains characters this console cannot encode",
                file=sys.stderr,
            )
        except (OSError, UnicodeEncodeError):
            pass
        code = 2
    except BrokenPipeError:
        _silence_stdout()
        return 0
    except SystemExit:
        # --help/--version/usage errors exit via SystemExit; flush here
        # so a closed pipe cannot turn that exit into a shutdown error.
        _flush_stdout()
        raise
    if _flush_stdout():
        return 0
    return code


if __name__ == "__main__":
    raise SystemExit(main())
