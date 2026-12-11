# dmarc-drift

[![CI](https://github.com/kayal-cyber/dmarc-drift/actions/workflows/ci.yml/badge.svg)](https://github.com/kayal-cyber/dmarc-drift/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Made by KAYAL](https://img.shields.io/badge/made%20by-KAYAL-0b7285)](https://github.com/kayal-cyber)
[![GitHub stars](https://img.shields.io/github/stars/kayal-cyber/dmarc-drift?style=social)](https://github.com/kayal-cyber/dmarc-drift)

> Snapshot email-authentication DNS posture per domain, diff two snapshots,
> and fail CI when DMARC, SPF, or DKIM quietly gets weaker.

`dmarc-drift` reads the DNS records that decide whether mail from a domain
can be spoofed: DMARC policy (`p`/`sp`/`np`/`pct`, alignment mode, `rua`/`ruf`),
the SPF record expanded into its `include:` tree with lookup costs, DKIM
selector keys (size read from the key itself, testing flag, revoked empty
keys), and MTA-STS / TLS-RPT presence. `audit` prints severity-ranked
findings now, each with why it matters, the evidence, and a next step, and
`--suggest-fix` adds a corrected TXT record per affected name built from the
parsed record. `snapshot` stores the normalized posture as JSON; `diff` and
`gate` compare two snapshots with named regression rules so a change like
`p=reject` becoming `p=none`, an SPF record crossing the 10-lookup limit, or
a DKIM `t=y` flag appearing fails a pipeline instead of slipping through.
`drift` reads a directory of dated snapshots and reports the first snapshot
in which each regression appeared.

## Features

- DMARC checks: missing, multiple, malformed, wrong-name records; `p=none`
  and `p=quarantine` called out; weaker `sp`/`np` next to a strong `p`,
  partial `pct`, missing `rua`, bad `rua`/`ruf`, unknown tags, strict alignment.
- SPF explanation: recursive `include:`/`redirect=` tree with per-branch
  lookup costs, the RFC 7208 limits (10 DNS lookups, 2 void lookups),
  cycle paths, and the costliest branches ranked. Also catches `+all`
  (any host may send), `?all`, `~all`, a missing closing `all`, multiple or
  malformed records, and the deprecated `ptr` mechanism.
- DKIM checks per selector: missing record for a selector you named,
  malformed key record, revoked empty key, `t=y` testing mode, and RSA key
  size read from the DER modulus (under 2048 bits flagged, under 1024 worse).
- MTA-STS and TLS-RPT records parsed for presence and basic validity, plus
  a BIMI prerequisite flag (valid DMARC at `quarantine`/`reject`, `pct=100`).
- Snapshots are plain JSON (schema 1). `diff` classifies every change as a
  regression, improvement, or plain change, and suppresses cascades: when
  `p` weakens, the derived `sp`/`np` drops do not fire a second finding for
  the same cause, and a malformed record yields one finding, not one per rule.
- `drift DIR` loads every snapshot JSON in a directory oldest-first (by the
  `created_at` stored in each file) and lists the first snapshot in which
  each regression appeared, so "when did this domain get weaker?" is one
  command over files you already keep. A stray non-snapshot `.json` file
  fails the run with its name instead of silently dropping a period.
- `audit --suggest-fix` prints a corrected TXT record for each affected name
  (for example `p` raised to reject with `pct=100`, a weak SPF closing
  mechanism replaced with `-all`, `t=y` removed from a DKIM record), built
  from the parsed tags. It is a starting point to check before publishing.
  Findings that need data the tool does not have, such as a new DKIM key,
  get no invented record.
- Offline fixtures or live DNS behind the same interface. `--json` on every
  command that prints a report; live runs print the authorized-use banner
  to stderr so stdout stays machine-readable (fixture runs and `diff`/`gate`
  print no banner).

## Why another tool?

checkdmarc answers "is this domain's record valid right now?" very well,
and hosted monitors answer it behind an account. Neither keeps your own
snapshot history or fails a build when the posture gets worse, and neither
shows which nested vendor `include:` is eating the SPF lookup budget.
dmarc-drift is that narrower layer: stored snapshots, named regression
rules, a CI gate, and an SPF cost tree, over a deliberately small parser.

## Installation

With [pipx](https://pipx.pypa.io/) (recommended for CLI tools):

```bash
pipx install git+https://github.com/kayal-cyber/dmarc-drift
```

Or from a clone:

```bash
git clone https://github.com/kayal-cyber/dmarc-drift
cd dmarc-drift
pip install .
```

Live DNS mode needs `dnspython`, which is installed as a dependency.
Fixture mode (and the whole test suite) runs without network access.

## Usage

```bash
# Findings for one domain, from a fixture file (offline)
dmarc-drift audit example.org --from-fixture examples/zones.json

# Same, as JSON for scripts
dmarc-drift audit example.org --from-fixture examples/zones.json --json

# Findings plus a corrected record per affected name
dmarc-drift audit example.org --from-fixture examples/zones.json --suggest-fix

# Snapshot now, snapshot again later, then compare
dmarc-drift snapshot example.org --from-fixture examples/zones.json --out before.json
dmarc-drift snapshot example.org --from-fixture examples/zones.json --out after.json
dmarc-drift diff before.json after.json
dmarc-drift gate before.json after.json        # exit 1 on a regression

# First-seen timeline over a directory of dated snapshots
mkdir -p snapshots
dmarc-drift snapshot example.org --from-fixture examples/zones.json --out snapshots/2026-01-01.json
dmarc-drift drift snapshots

# Explain one SPF record and where its lookup budget goes
dmarc-drift spf-tree example.org --from-fixture examples/zones.json

dmarc-drift --help
```

Without `--from-fixture`, the named domains are queried live (TXT only).
`spf-tree --record TEXT` explains a supplied record instead of looking up
the root domain (its `include:`/`redirect=` targets still resolve).
Domains on the command line are the scope; `--scope FILE` / `--allow ENTRY`
optionally restrict them further, and an out-of-scope domain is refused
before any query. Live defaults: 5s per-query timeout (`--timeout`), 0.2s
between queries (`--delay`), 500 queries per run (`--max-queries`). While
expanding an SPF tree, `include:`/`redirect=` targets are followed with TXT
lookups under the same cap; nothing else leaves the machine, and no mail
is ever sent.

Fixture files are either a JSON object mapping names to records
(`{"_dmarc.example.org": ["v=DMARC1; p=reject; ..."]}`, or
`{"name": {"TXT": [...], "A": [...], "MX": [...]}}`, or a list of
`{"name", "type", "value"}` objects) or zone-like text:
`name [ttl] [IN] TXT|A|AAAA|MX|CNAME rdata` lines with `$ORIGIN` support
and `;` comments. TXT values may be split across quoted strings.

DKIM selectors come from `--dkim-selector SEL` (repeatable) and, in fixture
mode, from any `<sel>._domainkey.<domain>` names present in the data.

Exit codes: `0` clean, `1` findings/regressions at or above the command's
threshold, `2` usage error. `audit` defaults to `--min-severity MEDIUM`;
`gate` (and `diff --fail-on-regression`) defaults to `--min-severity LOW`,
so any regression fails. `drift` defaults to `--min-severity LOW` the same
way and exits `1` when a regression at or above it appears anywhere in the
history. `snapshot` only writes data and exits `0`.
`spf-tree` exits `1` when the tree predicts a permerror.

## What counts as a regression

`diff`/`gate` compare the normalized fields in the snapshots, not the
stored findings text. Regressions include: DMARC/SPF record removed or
turned invalid, `p`/`sp`/`np` downgrades, `pct` drops, `rua`/`ruf` removed,
SPF `all` qualifier weakened (with `redirect=` present the ignored `all`
is not judged), the DNS-lookup count crossing 10, void lookups crossing 2,
an include cycle appearing, a changed SPF `redirect=` target, a DKIM
selector disappearing, entering testing mode, shrinking RSA key, or turning
malformed, and MTA-STS/TLS-RPT records removed or broken. Lookup and void
counts under a limit are only judged when the evaluation behind them was
complete; a partial tree whose counted lookups already exceed a limit is
flagged as at-least, since those lookups were really performed.

SPF counting is the documented simplification from RFC 7208 section 4.6.4:
each `include`, `a`, `mx`, `ptr`, `exists`, and `redirect` costs one lookup
however much it fans out underneath, and `all`/`ip4`/`ip6` cost zero. Void
lookups (a lookup that returns no data) are determined from fixture data;
in live mode only TXT is queried, so `a`/`mx`/`exists` void state stays
unknown, and `ptr` void state is never determined. SPF macros (`%{i}` and
friends) are not expanded.

## Example output

```bash
$ dmarc-drift audit example.org --from-fixture examples/zones.json
```

```text
3 finding(s) need attention (1 at or above MEDIUM) across 1 domain(s):
example.org MEDIUM DMARC_PCT_PARTIAL: DMARC pct=50 samples only part of the traffic
  WHY: The stated policy is applied to pct percent of failing mail; the rest escapes enforcement even at p=reject.
  EVIDENCE: v=DMARC1; p=quarantine; pct=50; rua=mailto:dmarc@example.org
  NEXT STEP: Raise pct to 100 once the sampled reports look clean.
example.org LOW DMARC_POLICY_QUARANTINE: DMARC policy is p=quarantine
  WHY: Quarantined mail lands in junk rather than being rejected; some receivers still deliver it to an inbox folder.
  EVIDENCE: v=DMARC1; p=quarantine; pct=50; rua=mailto:dmarc@example.org
  NEXT STEP: Prefer p=reject once alignment rates are clean.
example.org INFO DKIM_KEY_REVOKED: DKIM selector 'sel1' is revoked (empty p=)
  WHY: An empty p publishes a revoked key by design; signatures made with the retired private key no longer verify. This is correct only if the selector is truly retired.
  EVIDENCE: empty key at sel1._domainkey.example.org
  NEXT STEP: If the selector was retired accidentally, republish the key; otherwise this is expected.
```

Exit code `1` here, because `DMARC_PCT_PARTIAL` meets the default
`MEDIUM` threshold. With `--suggest-fix` the audit adds, after the findings:

```text
Suggested records (starting points: check before publishing):
_dmarc.example.org TXT: v=DMARC1; p=reject; pct=100; rua=mailto:dmarc@example.org
  fixes: DMARC_POLICY_QUARANTINE, DMARC_PCT_PARTIAL
  note: Apply p=reject only after rua reports show legitimate senders aligning; the suggested record keeps every other tag as published.
```

And `drift` over two snapshots where `p` dropped from reject to none:

```bash
$ dmarc-drift drift snapshots
```

```text
1 regression(s) first seen across 2 snapshots (2026-01-01T00:00:00+00:00 -> 2026-02-01T00:00:00+00:00):
FIRST SEEN                 DOMAIN       SEVERITY  CODE                     DETAIL
-------------------------  -----------  --------  -----------------------  ---------------------------------------------
2026-02-01T00:00:00+00:00  example.org  HIGH      DMARC_POLICY_DOWNGRADED  DMARC policy weakened from p=reject to p=none
```

The same fixture through `spf-tree`:

```bash
$ dmarc-drift spf-tree example.org --from-fixture examples/zones.json
```

```text
example.org SPF tree (fixture): 5 DNS lookups, 0 void, complete=yes
v=spf1 include:inc-a.example include:inc-b.example -all
|-- include:inc-a.example [inc-a.example] (+1 lookup)
|   |-- ip4:192.0.2.10
|   |-- ip4:192.0.2.11
|   |-- include:inc-b.example [inc-b.example] (+1 lookup)
|   |   |-- ip4:198.51.100.20
|   |   |-- exists:probe.example (+1 lookup)
|   |   `-- -all
|   `-- -all
|-- include:inc-b.example [inc-b.example] (+1 lookup)
|   |-- ip4:198.51.100.20
|   |-- exists:probe.example (+1 lookup)
|   `-- -all
`-- -all
top contributors:
  include:inc-a.example = 3 lookups (0 void)
  include:inc-b.example = 2 lookups (0 void)
```

Note `inc-b.example` is counted twice: once nested under `inc-a.example`
and once directly, which is how receivers evaluate it.

## Development

```bash
pip install -e ".[dev]"
ruff check .
python -m pytest -q
```

Tests are offline and use synthetic `.example` domains and lookups only.

## Legal & ethical use

Use this tool only on domains you own or are explicitly authorized to test.
Live mode issues DNS queries for the domains named on the command line
(and, during SPF expansion, for the include targets those records name);
make sure that activity is within your authorization before running it.

## Disclaimer

This software is provided "as is", for authorized security testing and
education only. The author takes no responsibility for misuse or damage
caused by its use. You are responsible for having permission for every
domain you query and for complying with applicable laws.

## License

MIT — see [LICENSE](LICENSE).

---

If dmarc-drift helped you, please give it a star on GitHub to support the project: https://github.com/kayal-cyber/dmarc-drift

Made by [KAYAL](https://github.com/kayal-cyber)
