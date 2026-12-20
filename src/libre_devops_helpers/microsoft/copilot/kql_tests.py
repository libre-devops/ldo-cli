"""Test Copilot agents' KQL offline, in the Kusto emulator: ``.kql`` files, and the
``Template`` of each KQL skill in a Security Copilot manifest.

A query's tests are the file ``<name>.yaml`` anywhere under the tests folder, named for the
``.kql`` file's stem or the skill's ``Name``, in the format of ``xdr hunts test`` with two
keys more::

    cases:
      - name: Two high severity incidents breach the four hour SLA
        inputs: {SlaHours: "4"}        # values for the query's {{Name}} placeholders
        expect: rows                   # or no_rows
        count: 2                       # optional: exactly this many rows
        columns: [IncidentId, AgeHours]
        output:                        # optional: rows the result must hold
          - {IncidentId: "1", AgeHours: 6}
        rows:
          SecurityIncident:
            - {IncidentName: "1", Severity: High, CreatedTime: -6h}

Each case fills the placeholders with its ``inputs``, and a skill's ``DefaultValue`` fills
one a case leaves out. A placeholder that is not an input's name (``{{dataset:X}}``) is
the source of a query not yet rendered, and is said, not run.

The tables a query runs on are those of the product it targets: a skill's ``Target``
(Defender, or Sentinel and Log Analytics, or none for Kusto), and for a ``.kql`` file the
``target`` given, or else its name (``alerts.sentinel.kql``), or else Sentinel's when it
names a table only a workspace has, and Defender's otherwise. Sentinel's are a Log
Analytics workspace's, with Defender XDR's tables as its connector writes them there, as
Azure Monitor's reference lists them (``TimeGenerated``, no ``Timestamp``). Defender's are
its advanced hunting tables, with a workspace's own (``SigninLogs``) beside them, as
advanced hunting shows them once a Sentinel workspace is onboarded to the Defender portal.
Tables of one's own (``--tables``) come on top.

Public API::

    from libre_devops_helpers.microsoft.copilot import kql_tests

    queries = kql_tests.find([Path("build/test/agent")])
    for known, suite in kql_tests.load(queries, Path("tests"), extra_tables):
        results = testing.run(emulator, suite, known, now=now)
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Collection, Iterator, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from libre_devops_helpers.core import fields, util, yaml_reader
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.core.text_files import read_text
from libre_devops_helpers.microsoft.copilot import packages, security_copilot
from libre_devops_helpers.microsoft.detections import query_errors, tables, testing
from libre_devops_helpers.microsoft.detections.query_errors import QuerySource

KIND = testing.Kind(
    "query",
    testing.ROWS,
    testing.NO_ROWS,
    (*testing.HUNT_CASE_KEYS, "inputs", "output"),
    alerts=False,
    named_by="a query's tests are found by its name",
    counted="how many rows the query returns",
    plural="queries",
)
AUTO = "auto"
DEFENDER = "defender"
SENTINEL = "sentinel"
NONE = "none"
TARGETS = (AUTO, DEFENDER, SENTINEL, NONE)
# The tables each KQL skill Target runs on.
SKILL_TARGETS = {
    "Defender": DEFENDER,
    "Sentinel": SENTINEL,
    "SentinelDataLake": SENTINEL,
    "LogAnalytics": SENTINEL,
    "Kusto": NONE,
}
KQL_SUFFIX = ".kql"
_INPUT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


@dataclass
class Query:
    """A query to test: its ``name`` (which names its tests), the file it is in, the query
    as written there and where, the tables it runs on (``DEFENDER``, ``SENTINEL`` or
    ``NONE``), its inputs' default values, and what stops it being tested."""

    name: str
    path: Path
    text: str = ""
    source: QuerySource | None = None
    tables: str = DEFENDER
    defaults: dict[str, str] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)


def find(paths: Sequence[Path], *, target: str = AUTO) -> list[Query]:
    """The queries ``paths`` name: each ``.kql`` file and each KQL skill of a Security
    Copilot manifest, given or in a folder (at any depth). ``target`` says which product's
    tables a ``.kql`` file runs on; ``AUTO`` decides by its name and the tables it names."""
    if target not in TARGETS:
        raise ValueError(f"target is one of {', '.join(TARGETS)}")
    found: list[Query] = []
    for path in paths:
        for file in _files(path):
            if file.suffix == KQL_SUFFIX:
                found.append(_kql_file(file, target))
            else:
                found += _manifest(file)
    return found


def _files(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    if not path.is_dir():
        raise InputError(f"{path} does not exist", hint="name .kql files, manifests or folders")
    found = []
    for file in sorted(path.rglob("*")):
        hidden = any(part.startswith(".") for part in file.relative_to(path).parts)
        if hidden or not file.is_file():
            continue
        if file.suffix == KQL_SUFFIX or _is_manifest(file):
            found.append(file)
    return found


def _is_manifest(path: Path) -> bool:
    if path.suffix not in packages.DATA_SUFFIXES:
        return False
    try:
        document = packages.load(path.name, read_text(path).text)
    except InputError:
        return False
    return packages.kind_of(document) == packages.SECURITY_COPILOT


def _kql_file(path: Path, target: str) -> Query:
    text = read_text(path).text
    query = Query(path.stem, path, text, QuerySource(path, 1, 1, (0, 0)))
    if not text.strip():
        query.problems.append(f"{path}: the file holds no query")
    query.tables = _target(path, text) if target == AUTO else target
    return query


def _target(path: Path, text: str) -> str:
    """The tables a ``.kql`` file runs on, by its name's last part (``.defender``,
    ``.sentinel``), else Sentinel's for a query that names a table only a workspace has
    and none only Defender has, else Defender's."""
    suffix = path.stem.rpartition(".")[2].lower()
    if suffix in (DEFENDER, SENTINEL) and "." in path.stem:
        return suffix
    defender, sentinel = tables.defender_tables(), tables.sentinel_tables()
    named = tables.referenced(text, [*defender, *sentinel])
    only_defender = any(name not in sentinel for name in named)
    only_sentinel = any(name not in defender for name in named)
    return SENTINEL if only_sentinel and not only_defender else DEFENDER


def _manifest(path: Path) -> list[Query]:
    """Each KQL skill of the Security Copilot manifest at ``path``."""
    text = read_text(path).text
    scanned = yaml_reader.scan(text)
    if scanned.error is not None or scanned.places is None or not scanned.documents:
        raise InputError(f"{path} cannot be read: {scanned.error}")
    document = scanned.documents[0]
    if packages.kind_of(document) != packages.SECURITY_COPILOT:
        raise InputError(
            f"{path} is not a Security Copilot manifest",
            hint="name .kql files, or manifests with a Descriptor",
        )
    found: list[Query] = []
    for where, skill in _kql_skills(document):
        name = fields.text(skill, "Name") or f"skill {where}"
        query = Query(name, path)
        settings = fields.mapping(skill.get("Settings"))
        query.tables = SKILL_TARGETS.get(fields.text(settings, "Target"), DEFENDER)
        query.defaults = _defaults(skill)
        template = settings.get("Template")
        if isinstance(template, str) and template.strip():
            line, column = scanned.places.at(0, [*where, "Settings", "Template"])
            query.text = template
            query.source = query_errors.source_of(path, text, line, column, template)
        else:
            line, column = scanned.places.at(0, [*where, "Settings"])
            query.problems.append(
                f"{path}:{line}:{column}: {name} has no Template to test (a TemplateUrl or "
                "TemplateFile is read when the skill runs)"
            )
        found.append(query)
    return found


def _kql_skills(document: dict[str, Any]) -> Iterator[tuple[list[str | int], dict[str, Any]]]:
    groups = document.get("SkillGroups")
    for number, group in enumerate(groups if isinstance(groups, list) else []):
        if not isinstance(group, dict) or str(group.get("Format", "")).lower() != "kql":
            continue
        skills = group.get("Skills")
        for index, skill in enumerate(skills if isinstance(skills, list) else []):
            if isinstance(skill, dict):
                yield ["SkillGroups", number, "Skills", index], skill


def _defaults(skill: dict[str, Any]) -> dict[str, str]:
    """A skill's inputs' default values, as text."""
    found: dict[str, str] = {}
    for item in fields.items(skill.get("Inputs")):
        entry = fields.mapping(item)
        name, default = entry.get("Name"), entry.get("DefaultValue")
        if isinstance(name, str) and isinstance(default, str | int | float):
            found[name] = str(default).lower() if isinstance(default, bool) else str(default)
    return found


def load(
    queries: Sequence[Query],
    tests_folder: Path,
    extra: tables.Tables,
    *,
    cases: Collection[str] = (),
) -> list[tuple[tables.Tables, list[testing.RuleTests]]]:
    """Each query with its tests from ``tests_folder``, read and checked against the tables
    it runs on, with ``extra`` on top; with ``cases``, only the cases of those names. The
    queries come in groups, each with the tables its queries run on, in the order the first
    of each was given."""
    tests = testing.find_tests(tests_folder)
    names = Counter(query.name for query in queries)
    groups: dict[str, tuple[tables.Tables, list[testing.RuleTests]]] = {}
    for query in queries:
        if query.tables not in groups:
            groups[query.tables] = (known_tables(query.tables, extra), [])
        known, suite = groups[query.tables]
        rule = _rule(query, names[query.name] > 1)
        testing.read_tests(rule, tests.get(query.name, []), tests_folder, known, cases=cases)
        _fill_inputs(rule, query)
        suite.append(rule)
    return list(groups.values())


def known_tables(which: str, extra: tables.Tables) -> tables.Tables:
    """The tables a query runs on, and then ``extra``: a workspace's for ``SENTINEL``;
    for ``DEFENDER``, Defender's, with a workspace's own beside them; none for ``NONE``."""
    known: tables.Tables = {}
    if which in (SENTINEL, DEFENDER):
        known |= tables.sentinel_tables()
    if which == DEFENDER:
        known |= tables.defender_tables()
    return known | extra


def _rule(query: Query, repeated: bool) -> testing.RuleTests:
    rule = testing.RuleTests(query.name, query.path, KIND, source=query.source)
    rule.query = rule.written = query.text
    rule.problems += query.problems
    if repeated:
        rule.problems.append(
            f"{query.path}: another query is named {query.name} too, and {KIND.named_by}"
        )
    for name in security_copilot.placeholders(query.text):
        if not _INPUT.fullmatch(name):
            rule.problems.append(
                f"{_place(query, name)}: {{{{{name}}}}} is not an input: render the query "
                "in test mode first"
            )
    if rule.problems:
        rule.query = ""
    return rule


def _place(query: Query, name: str) -> str:
    """Where a placeholder is first written in the query's file, as ``file:line:column``."""
    source = query.source or QuerySource(query.path, 1, 1)
    at = query.text.find("{{" + name)
    before = query.text[: max(at, 0)]
    line = before.count("\n") + 1
    position = len(before) - (before.rfind("\n") + 1) + 1
    placed = source.place(query.text, line, position)
    found_line, column = placed if placed else (source.line, source.column)
    return f"{query.path}:{found_line}:{column}"


def _fill_inputs(rule: testing.RuleTests, query: Query) -> None:
    """Fill each case's query with its inputs (or the skill's defaults), and note a case
    that leaves a placeholder empty, or gives an input the query does not have."""
    if not rule.query:
        return
    wanted = security_copilot.placeholders(query.text)
    filled: list[testing.Case] = []
    for case in rule.cases:
        problems = _input_problems(case, wanted, query.defaults)
        if problems:
            rule.problems += [
                f"{rule.tests}: case {case.name!r}: {problem}" for problem in problems
            ]
            continue
        values = query.defaults | case.inputs
        text = fill(query.text, values) if wanted else ""
        filled.append(replace(case, query=text))
    rule.cases = filled


def _input_problems(case: testing.Case, wanted: list[str], defaults: dict[str, str]) -> list[str]:
    found = [
        f"gives no value for {{{{{name}}}}}: add it to the case's inputs"
        for name in wanted
        if name not in case.inputs and name not in defaults
    ]
    for name in case.inputs:
        if name not in wanted:
            guess = util.closest(name, wanted)
            meant = f"; did you mean {guess}?" if guess else ""
            found.append(f"the query has no {{{{{name}}}}}{meant}")
    return found


def fill(text: str, values: dict[str, str]) -> str:
    """``text`` with each ``{{Name}}`` placeholder ``values`` gives replaced by its value."""

    def value(match: re.Match[str]) -> str:
        name = match.group(1).strip()
        return values.get(name, match.group(0))

    return re.sub(r"\{\{(.*?)\}\}", value, text, flags=re.DOTALL)
