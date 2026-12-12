"""SPF (RFC 7208) parsing and recursive chain explanation.

Lookup counting follows RFC 7208 section 4.6.4 in a deliberately simplified,
documented form: each ``include``, ``a``, ``mx``, ``ptr`` and ``exists``
mechanism and each ``redirect`` modifier counts as one DNS lookup, however
many hosts ``mx``/``a`` fan out to. ``all``, ``ip4`` and ``ip6`` count zero.
A lookup is *void* when it returns no data (RFC 7208 4.6.4, limit 2): for
``include``/``redirect`` that means the target has no SPF record in the data
available to the evaluator; for ``a``/``exists``/``mx`` it means no A/MX data.
Void state is only claimed when the resolver supplied that data: live mode
queries TXT only, so ``a``/``mx``/``exists`` void state stays unknown there,
and ``ptr`` void state is never determined from resolver data.

The evaluator walks ``include`` and ``redirect`` recursively with a nesting
stack, so a domain included twice on different branches is counted twice
(which is how receivers evaluate it) while a true cycle is reported with
its path.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

from dmarc_drift.findings import Finding
from dmarc_drift.resolver import FixtureResolver, ResolverError

LOOKUP_LIMIT = 10
LOOKUP_WARN_AT = 8
VOID_LIMIT = 2
MAX_DEPTH = 20
MAX_NODES = 2000  # safety cap on expanded tree nodes (hostile include graphs)

MECHANISMS = {"all", "ip4", "ip6", "include", "a", "mx", "ptr", "exists"}
COUNTED = {"include", "a", "mx", "ptr", "exists"}
QUALIFIERS = {"+": "pass", "-": "fail", "~": "softfail", "?": "neutral"}
# Rank for "how strict is the final all" comparisons (higher is stricter).
ALL_RANK = {"-": 3, "~": 2, "?": 1, "+": 0}


def is_spf_record(text: str) -> bool:
    if not isinstance(text, str):
        return False
    stripped = text.strip()
    return stripped == "v=spf1" or stripped.startswith("v=spf1 ") or stripped.startswith(
        "v=spf1\t"
    )


@dataclass
class SpfTerm:
    raw: str
    qualifier: str = "+"
    name: str = ""
    argument: str = ""
    is_modifier: bool = False
    malformed_reason: str = ""

    @property
    def lookup_cost(self) -> int:
        if self.is_modifier:
            return 1 if self.name == "redirect" else 0
        return 1 if self.name in COUNTED else 0

    def to_dict(self) -> dict:
        return {
            "raw": self.raw,
            "qualifier": self.qualifier,
            "name": self.name,
            "argument": self.argument,
            "is_modifier": self.is_modifier,
            "lookup_cost": self.lookup_cost,
        }


@dataclass
class SpfRecord:
    raw: str
    terms: list = field(default_factory=list)
    errors: list = field(default_factory=list)

    @property
    def valid(self) -> bool:
        return not self.errors

    @property
    def mechanisms(self) -> list:
        return [term for term in self.terms if not term.is_modifier]

    @property
    def modifiers(self) -> list:
        return [term for term in self.terms if term.is_modifier]

    @property
    def redirect(self) -> str:
        for term in self.modifiers:
            if term.name == "redirect":
                return term.argument.strip().lower().rstrip(".")
        return ""

    @property
    def all_term(self) -> SpfTerm | None:
        for term in self.mechanisms:
            if term.name == "all":
                return term
        return None

    @property
    def all_qualifier(self) -> str | None:
        term = self.all_term
        return term.qualifier if term else None

    @property
    def top_level_lookup_count(self) -> int:
        return sum(term.lookup_cost for term in self.terms)

    def to_dict(self) -> dict:
        return {
            "raw": self.raw,
            "terms": [term.to_dict() for term in self.terms],
            "errors": list(self.errors),
            "valid": self.valid,
            "all_qualifier": self.all_qualifier,
            "redirect": self.redirect or None,
            "top_level_lookup_count": self.top_level_lookup_count,
        }


_TERM_RE = re.compile(
    r"^(?P<q>[+\-~?])?(?P<name>[A-Za-z][A-Za-z0-9_-]*)(?:(?P<sep>[:/])(?P<arg>.*))?$"
)


def parse_spf_record(raw: str) -> SpfRecord:
    """Parse one SPF TXT string. Errors are fatal for evaluation."""
    if not isinstance(raw, str):
        record = SpfRecord(raw="")
        record.errors.append("record is not text")
        return record
    record = SpfRecord(raw=raw.strip())
    text = raw.strip()
    if not is_spf_record(text):
        record.errors.append("record does not start with v=spf1")
        return record
    body = text[len("v=spf1") :].strip()
    if not body:
        return record  # bare v=spf1 is valid and matches nothing

    for chunk in body.split():
        term = _parse_term(chunk, record)
        if term is not None:
            record.terms.append(term)
    redirects = [t for t in record.modifiers if t.name == "redirect"]
    if len(redirects) > 1:
        record.errors.append("multiple redirect modifiers (permerror per RFC 7208)")
    return record


_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]*$")
_DOMAIN_ARG_RE = re.compile(r"^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*\.?$")


def _valid_ip_argument(name: str, argument: str) -> bool:
    """Check an ip4/ip6 argument (address[/prefix]) really parses."""
    if "%" in argument:
        return True  # macro-expanded at evaluation time; cannot check here
    parts = argument.split("/")
    if len(parts) > 2 or not parts[0]:
        return False
    try:
        address = ipaddress.ip_address(parts[0])
    except ValueError:
        return False
    if name == "ip4" and address.version != 4:
        return False
    if name == "ip6" and address.version != 6:
        return False
    if len(parts) == 2:
        prefix = parts[1]
        bits = 32 if address.version == 4 else 128
        if not _valid_cidr_length(prefix, bits):
            return False
    return True


def _valid_cidr_length(text: str, bits: int) -> bool:
    if not (text.isascii() and text.isdigit()):
        return False
    # Strip leading zeros first: int() refuses very long digit strings.
    digits = text.lstrip("0") or "0"
    return len(digits) <= 3 and int(digits) <= bits


def _valid_dual_cidr(text: str) -> bool:
    """Check an ``a``/``mx`` dual cidr length: ``24`` or ``24//64``.

    RFC 7208 makes both cidr parts optional, so the IPv6-only form
    also validates. Callers pass the text after the first ``/``, which
    makes ``//64`` arrive here as ``/64``.
    """
    if not text:
        return False
    if text.startswith("/"):
        rest = text[1:]
        if not rest or "/" in rest:
            return False
        return _valid_cidr_length(rest, 128)
    parts = text.split("//")
    if len(parts) > 2:
        return False
    if len(parts) == 2:
        first, second = parts
        if "/" in first or "/" in second:
            return False
        if first and not _valid_cidr_length(first, 32):
            return False
        return _valid_cidr_length(second, 128)
    if "/" in parts[0]:
        return False
    return _valid_cidr_length(parts[0], 32)


def _valid_domain_argument(name: str, argument: str) -> bool:
    """Check a plain domain-spec argument (no cidr part is allowed here)."""
    if "%" in argument:
        return True  # macro-expanded at evaluation time; cannot check here
    if "/" in argument:
        return False
    return bool(_DOMAIN_ARG_RE.match(argument))


def _valid_a_mx_argument(argument: str, sep: str | None) -> bool:
    """Check an ``a``/``mx`` argument: domain, domain/cidr, or bare cidr."""
    if "%" in argument:
        return True  # macro-expanded at evaluation time; cannot check here
    if sep == "/":
        return _valid_dual_cidr(argument)
    if "/" in argument:
        domain, cidr = argument.split("/", 1)
        return bool(_DOMAIN_ARG_RE.match(domain)) and _valid_dual_cidr(cidr)
    return bool(_DOMAIN_ARG_RE.match(argument))


def _parse_term(chunk: str, record: SpfRecord) -> SpfTerm | None:
    qualifier_char = chunk[0] if chunk and chunk[0] in "+-~?" else None
    rest = chunk[1:] if qualifier_char else chunk

    # Modifiers look like name=value (exp=..., redirect=..., unknown=...).
    # They must be recognized before the mechanism regex, which has no '='.
    if "=" in rest:
        mod_name, _, mod_value = rest.partition("=")
        if not _NAME_RE.match(mod_name):
            record.errors.append(f"unparseable term {chunk!r}")
            return SpfTerm(raw=chunk, malformed_reason="unparseable")
        if qualifier_char:
            record.errors.append(f"qualifier on modifier {chunk!r}")
        term = SpfTerm(
            raw=chunk,
            qualifier="+",
            name=mod_name.lower(),
            argument=mod_value.strip(),
            is_modifier=True,
        )
        if term.name == "redirect":
            if not mod_value.strip():
                record.errors.append("redirect modifier has no domain")
            elif not _valid_domain_argument("redirect", mod_value.strip()):
                record.errors.append(
                    f"redirect modifier is not a domain name: {mod_value!r}"
                )
        return term

    match = _TERM_RE.match(chunk)
    if not match:
        record.errors.append(f"unparseable term {chunk!r}")
        return SpfTerm(raw=chunk, malformed_reason="unparseable")
    name = match.group("name").lower()
    argument = (match.group("arg") or "").strip()

    term = SpfTerm(
        raw=chunk,
        qualifier=qualifier_char or "+",
        name=name,
        argument=argument,
    )
    if name not in MECHANISMS:
        record.errors.append(f"unknown mechanism {name!r} (permerror per RFC 7208)")
        term.malformed_reason = "unknown mechanism"
        return term

    sep = match.group("sep")
    if name in ("include", "exists"):
        if sep != ":" or not argument:
            record.errors.append(f"mechanism {name!r} needs a domain argument")
        elif not _valid_domain_argument(name, argument):
            record.errors.append(
                f"mechanism {name!r} argument is not a domain name: {argument!r}"
            )
    if name == "all" and argument:
        record.errors.append("all mechanism takes no argument")
    if name in ("ip4", "ip6"):
        if sep != ":" or not argument:
            record.errors.append(f"mechanism {name!r} needs an address argument")
        elif not _valid_ip_argument(name, argument):
            record.errors.append(
                f"{name} argument is not a valid address: {argument!r}"
            )
    if name == "ptr":
        if sep is not None and sep != ":":
            record.errors.append("ptr takes an optional domain after ':'")
        elif sep == ":" and not argument:
            record.errors.append("mechanism 'ptr' needs a domain argument")
        elif argument and not _valid_domain_argument(name, argument):
            record.errors.append(
                f"mechanism {name!r} argument is not a domain name: {argument!r}"
            )
    if name in ("a", "mx"):
        if sep == ":" and (not argument or argument.startswith("/")):
            record.errors.append(f"mechanism {name!r} needs a domain argument")
        elif sep == "/" and not argument:
            record.errors.append(f"mechanism {name!r} needs a cidr argument")
        elif argument and not _valid_a_mx_argument(argument, sep):
            record.errors.append(
                f"mechanism {name!r} argument is not a valid domain/cidr: "
                f"{argument!r}"
            )
    return term


# --------------------------------------------------------------------------
# Recursive evaluation
# --------------------------------------------------------------------------


@dataclass
class SpfNode:
    domain: str
    term: str
    kind: str  # root | include | redirect | mechanism | cycle | unresolved
    lookup_cost: int = 0
    void: bool = False
    qualifier: str = "+"
    result_if_matched: str = ""
    record: str = ""
    children: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    error: str = ""

    @property
    def subtree_cost(self) -> int:
        return self.lookup_cost + sum(child.subtree_cost for child in self.children)

    @property
    def subtree_voids(self) -> int:
        return (1 if self.void else 0) + sum(
            child.subtree_voids for child in self.children
        )

    def walk(self):
        yield self
        for child in self.children:
            yield from child.walk()

    def to_dict(self) -> dict:
        return {
            "domain": self.domain,
            "term": self.term,
            "kind": self.kind,
            "qualifier": self.qualifier,
            "result_if_matched": self.result_if_matched,
            "lookup_cost": self.lookup_cost,
            "subtree_lookup_cost": self.subtree_cost,
            "void": self.void,
            "record": self.record,
            "notes": list(self.notes),
            "error": self.error,
            "children": [child.to_dict() for child in self.children],
        }


@dataclass
class SpfTree:
    root_domain: str
    root: SpfNode
    total_lookups: int
    total_voids: int
    complete: bool  # False when some branch could not be resolved from data
    has_cycle: bool
    cycle_paths: list = field(default_factory=list)
    errors: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    # False when some mechanisms' void state could not be determined from
    # the resolver data (for example live TXT-only ``a``/``mx`` lookups).
    void_complete: bool = True

    @property
    def over_budget(self) -> bool:
        return self.total_lookups > LOOKUP_LIMIT

    @property
    def over_void_limit(self) -> bool:
        return self.total_voids > VOID_LIMIT

    @property
    def permerror_predicted(self) -> bool:
        return bool(
            self.over_budget or self.over_void_limit or self.has_cycle or self.errors
        )

    def top_contributors(self, limit: int = 5) -> list:
        """Top-level branches ranked by subtree lookup cost, most costly first."""
        ranked = sorted(
            self.root.children, key=lambda node: node.subtree_cost, reverse=True
        )
        return [
            {
                "term": node.term,
                "domain": node.domain,
                "subtree_lookups": node.subtree_cost,
                "subtree_voids": node.subtree_voids,
            }
            for node in ranked[:limit]
            if node.subtree_cost
        ]

    def to_dict(self) -> dict:
        return {
            "root_domain": self.root_domain,
            "total_lookups": self.total_lookups,
            "total_voids": self.total_voids,
            "lookup_limit": LOOKUP_LIMIT,
            "void_limit": VOID_LIMIT,
            "complete": self.complete,
            "void_complete": self.void_complete,
            "has_cycle": self.has_cycle,
            "cycle_paths": list(self.cycle_paths),
            "over_budget": self.over_budget,
            "over_void_limit": self.over_void_limit,
            "permerror_predicted": self.permerror_predicted,
            "errors": list(self.errors),
            "warnings": list(self.warnings),
            "top_contributors": self.top_contributors(),
            "tree": self.root.to_dict(),
        }


def _spf_texts(resolver, domain: str) -> list[str]:
    try:
        texts = resolver.txt(domain)
    except Exception:
        return []
    if not texts:
        return []
    try:
        return [t for t in texts if is_spf_record(t)]
    except TypeError:
        return []


def _target_domain(term: SpfTerm, current_domain: str) -> str:
    argument = term.argument.strip().lower()
    if re.fullmatch(r"\d+(/\d+|//\d+)?", argument):
        return current_domain  # a/24 style: cidr only, domains defaults
    argument = argument.split("/")[0].rstrip(".")
    return argument or current_domain


def evaluate_spf(domain: str, resolver, root_record_text: str | None = None,
                 max_depth: int = MAX_DEPTH, max_nodes: int = MAX_NODES) -> SpfTree:
    """Expand the SPF policy for ``domain`` from ``resolver`` into a tree.

    ``root_record_text`` overrides the root record (used by
    ``spf-tree --record``); includes and redirects are still resolved
    through ``resolver``.
    """
    root_domain = domain.strip().lower().rstrip(".")
    errors: list[str] = []
    warnings: list[str] = []
    cycle_paths: list[str] = []

    if isinstance(root_record_text, str):
        root_text = root_record_text
    elif root_record_text is not None:
        root_text = ""
        errors.append("record is not text")
    else:
        texts = _spf_texts(resolver, root_domain)
        if not texts:
            root = SpfNode(
                domain=root_domain,
                term="",
                kind="root",
                record="",
                error=f"no SPF record found for {root_domain!r} in the available data",
            )
            return SpfTree(
                root_domain=root_domain,
                root=root,
                total_lookups=0,
                total_voids=0,
                complete=False,
                has_cycle=False,
                cycle_paths=[],
                errors=[root.error],
                warnings=[],
                void_complete=False,
            )
        if len(texts) > 1:
            errors.append(
                f"{len(texts)} SPF records at {root_domain}; receivers permerror"
            )
        root_text = texts[0]

    root = SpfNode(domain=root_domain, term=root_text, kind="root", record=root_text)
    parsed_root = parse_spf_record(root_text)
    state = {
        "complete": True,
        "void_complete": not errors,
        "nodes": 0,
        "capped": False,
    }
    _expand(
        domain=root_domain,
        parsed=parsed_root,
        node=root,
        resolver=resolver,
        stack=[root_domain],
        depth=0,
        max_depth=max_depth,
        errors=errors,
        warnings=warnings,
        cycle_paths=cycle_paths,
        state=state,
        max_nodes=max_nodes,
    )
    return SpfTree(
        root_domain=root_domain,
        root=root,
        total_lookups=root.subtree_cost,
        total_voids=root.subtree_voids,
        complete=state["complete"] and not errors,
        void_complete=state["void_complete"] and not errors,
        has_cycle=bool(cycle_paths),
        cycle_paths=cycle_paths,
        errors=errors,
        warnings=warnings,
    )


def _expand(domain, parsed, node, resolver, stack, depth, max_depth,
            errors, warnings, cycle_paths, state, max_nodes=MAX_NODES) -> None:
    if parsed.errors:
        for error in parsed.errors:
            message = f"{domain}: {error}"
            if message not in errors:
                errors.append(message)
        state["complete"] = False
        state["void_complete"] = False
        return

    def charge() -> bool:
        state["nodes"] += 1
        if state["nodes"] > max_nodes:
            if not state["capped"]:
                state["capped"] = True
                errors.append(
                    f"{domain}: SPF expansion stopped at node cap {max_nodes}"
                )
                state["complete"] = False
                state["void_complete"] = False
            return False
        return True

    redirect_term = next(
        (t for t in parsed.modifiers if t.name == "redirect"), None
    )
    if redirect_term is not None:
        if not charge():
            return
        mechs = parsed.mechanisms
        if mechs:
            warnings.append(
                f"{domain}: redirect= is present alongside {len(mechs)} "
                "mechanism(s); receivers evaluate the redirect target and "
                "ignore the mechanisms in this record"
            )
        child = _follow(
            kind="redirect",
            term=redirect_term,
            current_domain=domain,
            target=_target_domain(redirect_term, domain),
            resolver=resolver,
            stack=stack,
            depth=depth,
            max_depth=max_depth,
            errors=errors,
            warnings=warnings,
            cycle_paths=cycle_paths,
            state=state,
            max_nodes=max_nodes,
        )
        node.children.append(child)
        return

    for term in parsed.terms:
        if not charge():
            return
        if term.is_modifier:
            if term.name == "exp":
                node.notes.append(f"{domain}: exp={term.argument} noted (not evaluated)")
            continue
        if term.name == "include":
            child = _follow(
                kind="include",
                term=term,
                current_domain=domain,
                target=_target_domain(term, domain),
                resolver=resolver,
                stack=stack,
                depth=depth,
                max_depth=max_depth,
                errors=errors,
                warnings=warnings,
                cycle_paths=cycle_paths,
                state=state,
                max_nodes=max_nodes,
            )
            node.children.append(child)
        elif term.name in ("a", "mx", "ptr", "exists"):
            target = _target_domain(term, domain)
            child = SpfNode(
                domain=target,
                term=term.raw,
                kind="mechanism",
                lookup_cost=1,
                qualifier=term.qualifier,
                result_if_matched=QUALIFIERS[term.qualifier],
            )
            if term.name == "ptr":
                child.notes.append("ptr is deprecated (RFC 7208 5.5)")
                child.notes.append("void state is not determined from resolver data")
                state["void_complete"] = False
            elif isinstance(resolver, FixtureResolver):
                if term.name == "a":
                    # The a mechanism matches A or AAAA data (RFC 7208 5.3).
                    if not (resolver.a(target) or resolver.aaaa(target)):
                        child.void = True
                        child.notes.append(f"no A/AAAA data for {target} in fixture (void)")
                        if not resolver.has_name(target):
                            child.notes.append(f"{target} not present in fixture data")
                            state["complete"] = False
                            state["void_complete"] = False
                elif term.name == "exists":
                    if not resolver.a(target):
                        child.void = True
                        child.notes.append(f"no A data for {target} in fixture (void)")
                        if not resolver.has_name(target):
                            child.notes.append(f"{target} not present in fixture data")
                            state["complete"] = False
                            state["void_complete"] = False
                elif term.name == "mx":
                    if not resolver.mx(target):
                        child.void = True
                        child.notes.append(f"no MX data for {target} in fixture (void)")
                        if not resolver.has_name(target):
                            child.notes.append(f"{target} not present in fixture data")
                            state["complete"] = False
                            state["void_complete"] = False
            else:
                # Live mode is TXT-only: whether a/mx/exists returned data
                # is unknown, so the void total must not be treated as known.
                child.notes.append("void state unknown from TXT-only resolver data")
                state["void_complete"] = False
            node.children.append(child)
        elif term.name == "all":
            node.children.append(
                SpfNode(
                    domain=domain,
                    term=term.raw,
                    kind="mechanism",
                    lookup_cost=0,
                    qualifier=term.qualifier,
                    result_if_matched=QUALIFIERS[term.qualifier],
                )
            )
            # all matches every host, so receivers stop here; terms
            # after it are never evaluated and induce no lookups.
            break
        else:  # ip4 / ip6 cost nothing to count
            node.children.append(
                SpfNode(
                    domain=domain,
                    term=term.raw,
                    kind="mechanism",
                    lookup_cost=0,
                    qualifier=term.qualifier,
                    result_if_matched=QUALIFIERS[term.qualifier],
                )
            )


def _follow(kind, term, current_domain, target, resolver, stack, depth,
            max_depth, errors, warnings, cycle_paths, state,
            max_nodes=MAX_NODES) -> SpfNode:
    child = SpfNode(
        domain=target,
        term=term.raw,
        kind=kind,
        lookup_cost=1,
        qualifier=term.qualifier,
        result_if_matched=QUALIFIERS.get(term.qualifier, ""),
    )
    if target in stack:
        path = " -> ".join(stack + [target])
        child.kind = "cycle"
        child.error = f"{kind} cycle: {path}"
        cycle_paths.append(path)
        return child
    if depth + 1 > max_depth:
        child.error = f"max depth {max_depth} exceeded at {target}"
        errors.append(child.error)
        state["complete"] = False
        state["void_complete"] = False
        return child

    try:
        raw_texts = resolver.txt(target) or []
        texts = [t for t in raw_texts if is_spf_record(t)]
    except Exception as exc:
        # A failed lookup must stay honest: mark this branch unresolved
        # instead of guessing a cost for the unseen subtree.
        child.kind = "unresolved"
        child.error = str(exc) if isinstance(exc, ResolverError) else (
            f"{type(exc).__name__}: {exc}"
        )
        child.notes.append(
            "not resolved from the available data; counts for this branch "
            "are a lower bound"
        )
        state["complete"] = False
        state["void_complete"] = False
        return child

    if not texts:
        child.void = True
        child.notes.append(f"no SPF record at {target} (void lookup)")
        if isinstance(resolver, FixtureResolver) and not resolver.has_name(target):
            child.notes.append(f"{target} not present in fixture data")
            state["complete"] = False
            state["void_complete"] = False
        return child
    if len(texts) > 1:
        errors.append(f"{len(texts)} SPF records at {target}; receivers permerror")
        state["complete"] = False
        state["void_complete"] = False
    child.record = texts[0]
    parsed = parse_spf_record(texts[0])
    _expand(
        domain=target,
        parsed=parsed,
        node=child,
        resolver=resolver,
        stack=stack + [target],
        depth=depth + 1,
        max_depth=max_depth,
        errors=errors,
        warnings=warnings,
        cycle_paths=cycle_paths,
        state=state,
        max_nodes=max_nodes,
    )
    return child


def render_tree(node: SpfNode, lines: list | None = None, prefix: str = "",
                is_last: bool = True, is_root: bool = True) -> list:
    """Render a tree node as indented text lines."""
    if lines is None:
        lines = []
    label = node.term or f"(no SPF record for {node.domain})"
    bits = [label]
    if node.kind in ("include", "redirect", "cycle", "unresolved"):
        bits.append(f"[{node.domain}]")
    if node.lookup_cost:
        bits.append(f"(+{node.lookup_cost} lookup)")
    if node.void:
        bits.append("(void)")
    if node.error:
        bits.append(f"ERROR: {node.error}")
    connector = "" if is_root else ("`-- " if is_last else "|-- ")
    lines.append(f"{prefix}{connector}{' '.join(bits)}")
    child_prefix = prefix if is_root else prefix + ("    " if is_last else "|   ")
    for index, child in enumerate(node.children):
        render_tree(
            child,
            lines=lines,
            prefix=child_prefix,
            is_last=index == len(node.children) - 1,
            is_root=False,
        )
    return lines


def _looks_like_spf_attempt(text) -> bool:
    """True when a non-SPF TXT clearly tried to be an SPF record."""
    if not isinstance(text, str):
        return False
    tokens = text.strip().split()
    if not tokens:
        return False
    first = tokens[0].lower()
    return first.startswith("v=spf") or first.startswith("spf1")


def audit_spf(domain: str, texts: list, tree_summary: dict | None,
              unknown: bool = False) -> list:
    """Findings for a domain's SPF state (syntax, ``all``, budget).

    ``unknown`` means the apex lookup itself failed; absence then proves
    nothing, so no findings are emitted.
    """
    findings: list[Finding] = []
    if unknown:
        return findings
    texts = texts or []
    spf_texts = [t for t in texts if is_spf_record(t)]
    if not spf_texts:
        attempts = [t for t in texts if _looks_like_spf_attempt(t)]
        if attempts:
            findings.append(
                Finding(
                    domain,
                    "SPF_MALFORMED",
                    "HIGH",
                    "TXT at the apex has no usable SPF record",
                    "Receivers looking for v=spf1 at the apex find nothing "
                    "usable, so SPF authentication for this domain cannot pass.",
                    f"apex TXT: {attempts[0]}",
                    "Publish a single v=spf1 TXT record at the apex if this "
                    "domain sends mail.",
                )
            )
        else:
            findings.append(
                Finding(
                    domain,
                    "SPF_MISSING",
                    "MEDIUM",
                    "No SPF record",
                    "If this domain sends mail, receivers have no SPF policy "
                    "to check the connecting host against; the envelope "
                    "sender domain is unauthenticated.",
                    f"no v=spf1 TXT at {domain}",
                    "Publish v=spf1 with your sending hosts/processors and a "
                    "closing -all if the domain sends mail.",
                )
            )
        return findings

    if len(spf_texts) > 1:
        findings.append(
            Finding(
                domain,
                "SPF_MULTIPLE",
                "HIGH",
                "Multiple SPF records",
                "RFC 7208: more than one v=spf1 record is a permerror; "
                "receivers apply no SPF result, breaking authentication for "
                "legitimate mail.",
                f"{len(spf_texts)} records: " + " | ".join(spf_texts),
                "Merge the records into a single v=spf1 TXT record.",
            )
        )
        return findings

    record = parse_spf_record(spf_texts[0])
    if not record.valid:
        findings.append(
            Finding(
                domain,
                "SPF_MALFORMED",
                "HIGH",
                "SPF record is malformed",
                "A malformed SPF record evaluates to permerror at receivers, "
                "so legitimate mail from this domain fails SPF.",
                "; ".join(record.errors) + f" (record: {record.raw})",
                "Fix the flagged terms (unknown mechanism, missing argument, "
                "or qualifier on a modifier) and redeploy.",
            )
        )
        return findings

    raw = record.raw
    if record.redirect:
        findings.append(
            Finding(
                domain,
                "SPF_REDIRECT",
                "INFO",
                f"SPF policy delegated via redirect={record.redirect}",
                "The redirect target's SPF record decides the result; the "
                "mechanisms in this record (if any) are ignored by receivers.",
                raw,
                "Keep redirect targets free of loops and within the "
                "10-lookup budget; remove other mechanisms that are ignored.",
            )
        )

    # With redirect= receivers ignore this record's mechanisms (including
    # any all), so the all checks below only run without a redirect.
    all_term = record.all_term
    if record.redirect:
        pass  # delegation already reported above
    elif all_term is None:
        findings.append(
            Finding(
                domain,
                "SPF_NO_ALL",
                "MEDIUM",
                "SPF record has no closing all mechanism",
                "Hosts matching no mechanism get a neutral result (?), which "
                "many receivers treat as no SPF opinion; spoofed hosts are "
                "not actively failed.",
                raw,
                "End the record with -all (or ~all while testing) so unmatched "
                "hosts fail SPF.",
            )
        )
    elif all_term is not None:
        qualifier = all_term.qualifier
        if qualifier == "+":
            findings.append(
                Finding(
                    domain,
                    "SPF_ALL_PASS",
                    "CRITICAL",
                    "SPF ends in +all: any host may send as this domain",
                    "+all authorizes every host on the internet to pass SPF "
                    "for this domain, removing SPF as a spoofing barrier for "
                    "the envelope sender identity.",
                    raw,
                    "Replace +all with -all (deploy ~all first if senders are "
                    "still being inventoried).",
                )
            )
        elif qualifier == "?":
            findings.append(
                Finding(
                    domain,
                    "SPF_ALL_NEUTRAL",
                    "MEDIUM",
                    "SPF ends in ?all (neutral)",
                    "Unmatched hosts get a neutral result, which receivers "
                    "largely ignore, leaving the envelope identity "
                    "unauthenticated for non-listed hosts.",
                    raw,
                    "Move to -all (via ~all during testing) once legitimate "
                    "senders are enumerated.",
                )
            )
        elif qualifier == "~":
            findings.append(
                Finding(
                    domain,
                    "SPF_ALL_SOFTFAIL",
                    "LOW",
                    "SPF ends in ~all (softfail)",
                    "~all flags unmatched hosts without rejecting them; "
                    "receivers vary, and many still deliver the mail.",
                    raw,
                    "Promote to -all when sender inventory from reports is complete.",
                )
            )

    if any(term.name == "ptr" for term in record.mechanisms):
        findings.append(
            Finding(
                domain,
                "SPF_PTR",
                "LOW",
                "SPF uses the deprecated ptr mechanism",
                "ptr matching does reverse DNS per message, is deprecated by "
                "RFC 7208 5.5, and burns a lookup on an unreliable check "
                "that many receivers ignore.",
                raw,
                "Replace ptr with explicit ip4/ip6 ranges for your senders.",
            )
        )

    if tree_summary is not None:
        total = tree_summary.get("total_lookups")
        complete = tree_summary.get("complete")
        voids = tree_summary.get("total_voids")
        # A partial tree's counted lookups are a floor, not a guess: once
        # the floor alone is over the limit the record permerrors however
        # the rest evaluates. Counts under the limit stay unjudged until
        # the evaluation is complete.
        if isinstance(total, int) and not isinstance(total, bool):
            if total > LOOKUP_LIMIT:
                title = (
                    f"SPF needs {total} DNS lookups (limit {LOOKUP_LIMIT})"
                    if complete else
                    f"SPF needs at least {total} DNS lookups "
                    f"(limit {LOOKUP_LIMIT}; evaluation incomplete)"
                )
                findings.append(
                    Finding(
                        domain,
                        "SPF_LOOKUP_BUDGET_EXCEEDED",
                        "HIGH",
                        title,
                        "RFC 7208 4.6.4 caps evaluation at 10 DNS lookups; "
                        "over the limit receivers return permerror and "
                        "legitimate mail fails SPF.",
                        _contrib_evidence(tree_summary),
                        "Remove or flatten the costliest include(s) listed in "
                        "the evidence; `spf-tree` shows the per-branch cost.",
                    )
                )
            elif complete and total >= LOOKUP_WARN_AT:
                findings.append(
                    Finding(
                        domain,
                        "SPF_LOOKUP_BUDGET_NEAR_LIMIT",
                        "LOW",
                        f"SPF needs {total} of {LOOKUP_LIMIT} DNS lookups",
                        "The next vendor include or exists/a/mx term will push "
                        "evaluation over the 10-lookup permerror limit.",
                        _contrib_evidence(tree_summary),
                        "Flatten expensive includes or drop unused senders "
                        "before adding more mechanisms.",
                    )
                )
        void_complete = tree_summary.get("void_complete", complete)
        if isinstance(voids, int) and not isinstance(voids, bool) \
                and voids > VOID_LIMIT:
            void_title = (
                f"SPF makes {voids} void lookups (limit {VOID_LIMIT})"
                if void_complete else
                f"SPF makes at least {voids} void lookups "
                f"(limit {VOID_LIMIT}; evaluation incomplete)"
            )
            findings.append(
                Finding(
                    domain,
                    "SPF_VOID_LIMIT_EXCEEDED",
                    "HIGH",
                    void_title,
                    "RFC 7208 4.6.4: more than 2 void lookups (lookups "
                    "returning no data) is a permerror at receivers.",
                    f"void lookups: {voids}; limit {VOID_LIMIT}",
                    "Delete includes/exists terms pointing at empty or "
                    "nonexistent domains.",
                )
            )
        if tree_summary.get("has_cycle"):
            cycle_paths = tree_summary.get("cycle_paths")
            cycle_detail = (
                "; ".join(str(p) for p in cycle_paths)
                if isinstance(cycle_paths, (list, tuple)) else ""
            )
            findings.append(
                Finding(
                    domain,
                    "SPF_CYCLE",
                    "HIGH",
                    "SPF include/redirect cycle",
                    "A cycle makes evaluation loop until receivers abort "
                    "with permerror; legitimate mail fails SPF.",
                    cycle_detail,
                    "Break the cycle by removing the include/redirect that "
                    "closes the loop.",
                )
            )
    return findings


def _contrib_evidence(tree_summary: dict) -> str:
    parts = [f"total lookups: {tree_summary.get('total_lookups')}"]
    contributors = tree_summary.get("top_contributors")
    if not isinstance(contributors, (list, tuple)):
        contributors = []
    rendered = ", ".join(
        f"{item.get('term')} = {item.get('subtree_lookups')}"
        for item in contributors
        if isinstance(item, dict)
    )
    if rendered:
        parts.append(f"top contributors: {rendered}")
    return "; ".join(parts)
