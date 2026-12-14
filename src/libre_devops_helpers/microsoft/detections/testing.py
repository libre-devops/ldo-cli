"""Test custom detection rules offline: run each rule's query in the Kusto emulator against
the rows its test file gives, and check it alerts, or stays quiet, as each case says.

A rule is a YAML file in the layout of terraform-msgraph-xdr-custom-detection-rules. Its tests
are a YAML file of the same name anywhere under the tests folder: Terraform names a rule by
its file name, so the names are unique::

    cases:
      - name: Word launches encoded PowerShell
        expect: alert              # or no_alert
        count: 1                   # optional: exactly this many rows
        rows:
          DeviceProcessEvents:
            - Timestamp: -10m      # ten minutes before the run; or now, or a time and zone
              FileName: powershell.exe

A case may also have a ``description``, saying why it should or should not alert. A column a
row leaves out is empty. Each value is checked against its column's type first, since the
engine would quietly store a value of the wrong type as empty.

Each case runs alone, on its own rows. Besides alerting or not, a case passes only when the
query's result has the columns Defender needs to raise the alert
(``tables.required_columns``) and every column the rule maps (``mapped_columns``).

Given exclusions (``exclusions.read``), each rule's query runs as it is deployed: with the
``where`` those in force append to it, so a case shows whether an exclusion leaves out an
alert it should not.

Public API::

    from libre_devops_helpers.microsoft.detections import tables, testing
    from libre_devops_helpers.microsoft.detections.emulator import KustoEmulator

    known = tables.defender_tables()
    suite = testing.load(testing.find_rules([Path("rules")]), Path("tests"), known)
    with KustoEmulator.create() as emulator:
        for result in testing.run(emulator, suite, known, now=datetime.now(UTC)):
            print(result.rule, result.case, result.passed, result.detail)
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from libre_devops_helpers.core import fields, util, yaml_reader
from libre_devops_helpers.core.errors import ApiError, InputError
from libre_devops_helpers.core.text_files import read_text
from libre_devops_helpers.microsoft.detections import exclusions, query_errors
from libre_devops_helpers.microsoft.detections import tables as schemas
from libre_devops_helpers.microsoft.detections.emulator import KustoEmulator
from libre_devops_helpers.microsoft.detections.query_errors import QuerySource

ALERT = "alert"
NO_ALERT = "no_alert"
ROWS = "rows"
NO_ROWS = "no_rows"
SUFFIXES = (".yaml", ".yml")
CASE_KEYS = ("name", "description", "expect", "count", "rows")
HUNT_CASE_KEYS = ("name", "description", "expect", "count", "columns", "rows")
_GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_TIMESPAN = re.compile(r"-?(?:\d+\.)?\d{1,2}:\d{2}:\d{2}(?:\.\d{1,7})?")
_TIME_HINT = (
    "write now, an offset back from now such as -10m, -2h or -1h30m, or a time with its "
    "zone such as 2026-12-01T10:00:00Z"
)


@dataclass(frozen=True)
class Kind:
    """What the files under test are: detection rules, whose result must let Defender raise
    an alert, or hunting queries, which only return rows. Each case expects ``found`` or
    ``nothing``; ``alerts`` says whether Defender's alert columns and the columns a rule
    maps are required of the result."""

    noun: str
    found: str
    nothing: str
    case_keys: tuple[str, ...]
    alerts: bool
    # Why two files of one name cannot both be tested.
    named_by: str
    # What a case's count counts.
    counted: str


DETECTION = Kind(
    "rule",
    ALERT,
    NO_ALERT,
    CASE_KEYS,
    alerts=True,
    named_by="Terraform names a rule by its file name",
    counted="how many rows the alert has",
)
HUNT = Kind(
    "hunt",
    ROWS,
    NO_ROWS,
    HUNT_CASE_KEYS,
    alerts=False,
    named_by="a hunt's tests are found by its file name",
    counted="how many rows the hunt returns",
)


@dataclass(frozen=True)
class When:
    """A time a test gives: ``offset`` back from the run's start, or ``fixed``."""

    offset: timedelta | None = None
    fixed: datetime | None = None

    def at(self, now: datetime) -> str:
        """This time, in a run that starts at ``now``, as Kusto reads one."""
        moment = self.fixed if self.fixed is not None else now - (self.offset or timedelta())
        return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@dataclass(frozen=True)
class Case:
    """One test of a rule: what it should do, and the rows, by table, it runs on.
    ``columns`` are those a hunt's result must have."""

    name: str
    expect: str
    count: int | None
    rows: dict[str, list[dict[str, Any]]]
    columns: tuple[str, ...] = ()


@dataclass
class RuleTests:
    """A rule (or a hunt) and its tests, as read: ``problems`` says what is wrong with
    either, each on its own, and the cases are those that could be read. ``source`` is
    where the query is in the rule's file, ``written`` the query as it is there, and
    ``query`` the one that runs: with ``excluded``, the line its exclusions append."""

    name: str
    path: Path
    kind: Kind = DETECTION
    tests: Path | None = None
    query: str = ""
    written: str = ""
    source: QuerySource | None = None
    mapped: list[str] = field(default_factory=list)
    excluded: str = ""
    cases: list[Case] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class CaseResult:
    """How a case went: ``rows`` is how many the query returned (None when it did not run),
    and ``detail`` says why it failed. A problem with a rule or its tests is a result with
    no case."""

    rule: str
    case: str
    expect: str
    count: int | None
    rows: int | None
    passed: bool
    detail: str


def find_rules(paths: Sequence[Path], *, what: str = "rule files") -> list[Path]:
    """The files ``paths`` name: each file given, and every YAML file under each folder.
    ``what`` names them, for the error when one is not there."""
    found: list[Path] = []
    for path in paths:
        if path.is_dir():
            found.extend(_yaml_files(path))
        elif path.is_file():
            found.append(path)
        else:
            raise InputError(f"{path} does not exist", hint=f"name {what} or a folder of them")
    return list(dict.fromkeys(found))


def find_tests(folder: Path) -> dict[str, list[Path]]:
    """Every test file under ``folder``, by the name of the rule it tests (its file name)."""
    if not folder.is_dir():
        raise InputError(
            f"there is no tests folder {folder}",
            hint="give the folder holding the rules' tests with --tests",
        )
    found: dict[str, list[Path]] = {}
    for path in _yaml_files(folder):
        found.setdefault(path.stem, []).append(path)
    return found


def _yaml_files(folder: Path) -> list[Path]:
    return sorted(path for path in folder.rglob("*") if path.suffix in SUFFIXES and path.is_file())


def load(
    rule_paths: Sequence[Path],
    tests_folder: Path,
    known: schemas.Tables,
    *,
    cases: Collection[str] = (),
    kind: Kind = DETECTION,
    excluded: Sequence[exclusions.Exclusion] = (),
    today: date | None = None,
) -> list[RuleTests]:
    """Each rule in ``rule_paths`` with its tests from ``tests_folder``, read and checked
    against the tables ``known``; with ``cases``, only the cases of those names. ``kind``
    says whether they are detection rules or hunts. A rule's query has the ``where`` that
    the exclusions ``excluded`` in force on ``today`` append to it."""
    if excluded and today is None:
        raise ValueError("give today with the exclusions, to know which are in force")
    tests = find_tests(tests_folder)
    names = Counter(path.stem for path in rule_paths)
    suite: list[RuleTests] = []
    for path in rule_paths:
        rule = RuleTests(path.stem, path, kind)
        if names[path.stem] > 1:
            rule.problems.append(
                f"{path}: another {kind.noun} file is named {path.stem} too, and {kind.named_by}"
            )
        _read_rule(rule, excluded, today or date.min)
        _read_tests(rule, tests.get(path.stem, []), tests_folder, known)
        if cases:
            rule.cases = [case for case in rule.cases if case.name in cases]
        suite.append(rule)
    return suite


def _read_rule(rule: RuleTests, excluded: Sequence[exclusions.Exclusion], today: date) -> None:
    try:
        text = read_text(rule.path).text
    except InputError as exc:
        rule.problems.append(f"{rule.path}: {exc}")
        return
    scanned = yaml_reader.scan(text)
    if scanned.error is not None or scanned.places is None:
        rule.problems.append(f"{rule.path}: {scanned.error}")
        return
    spec = fields.mapping(scanned.documents[0])
    query = spec.get("query")
    if not isinstance(query, str) or not query.strip():
        rule.problems.append(f"{rule.path}: the {rule.kind.noun} has no query")
        return
    rule.query = rule.written = query
    rule.source = query_errors.source_of(rule.path, text, *scanned.places.at(0, ["query"]), query)
    if rule.kind.alerts:
        rule.mapped = mapped_columns(spec)
        names = exclusions.rule_names(rule.path, spec)
        columns = exclusions.entity_columns(spec)
        rule.excluded = exclusions.where(names, columns, excluded, today)
        rule.query = exclusions.apply(query, rule.excluded)


def mapped_columns(spec: Mapping[str, Any]) -> list[str]:
    """The result columns a rule names: each ``..._column`` value, in its alert's entity
    mappings and its automated actions, and the columns its custom details show."""
    found: list[str] = []
    _add_columns(spec, found)
    details = fields.mapping(fields.mapping(spec.get("alert")).get("custom_details"))
    for column in details.values():
        if isinstance(column, str) and column not in found:
            found.append(column)
    return found


def _add_columns(value: Any, found: list[str]) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if key.endswith("_column") and isinstance(item, str):
                if item not in found:
                    found.append(item)
            else:
                _add_columns(item, found)
    elif isinstance(value, list):
        for item in value:
            _add_columns(item, found)


def _read_tests(rule: RuleTests, paths: list[Path], folder: Path, known: schemas.Tables) -> None:
    if not paths:
        rule.problems.append(
            f"{rule.path}: no tests; write {rule.name}.yaml in {folder} or a folder under it"
        )
        return
    if len(paths) > 1:
        named = ", ".join(str(path) for path in paths)
        rule.problems.append(f"{rule.path}: {len(paths)} test files are named for it: {named}")
        return
    rule.tests = paths[0]
    reader = _TestFile(paths[0], known, rule.kind)
    rule.cases = reader.cases()
    rule.problems.extend(reader.problems)


class _TestFile:
    """Reads one test file, saying where each problem in it is."""

    def __init__(self, path: Path, known: schemas.Tables, kind: Kind = DETECTION) -> None:
        self.path = path
        self.known = known
        self.kind = kind
        self.problems: list[str] = []
        self.scan = yaml_reader.scan(read_text(path).text)

    def cases(self) -> list[Case]:
        """The cases that could be read, each problem with the rest noted."""
        if self.scan.error is not None:
            self.problems.append(f"{self.path}: {self.scan.error}")
            return []
        document = self.scan.documents[0]
        raw = document.get("cases") if isinstance(document, dict) else None
        if not isinstance(raw, list) or not raw:
            self._problem([], "a test file is a map with a list of cases")
            return []
        for key in document:
            if key != "cases":
                self._problem([key], f"{key} is not a test file's key: it holds cases", key=True)
        found = [case for index, item in enumerate(raw) if (case := self._case(index, item))]
        self._no_repeats(raw)
        return found

    def _no_repeats(self, raw: list[Any]) -> None:
        names = Counter(item.get("name") for item in raw if isinstance(item, dict))
        for index, item in enumerate(raw):
            name = item.get("name") if isinstance(item, dict) else None
            if isinstance(name, str) and names[name] > 1:
                self._problem(["cases", index, "name"], f"another case is named {name!r} too")

    def _case(self, index: int, raw: Any) -> Case | None:
        where: list[str | int] = ["cases", index]
        if not isinstance(raw, dict):
            self._problem(where, "a case is a map with a name, expect and rows")
            return None
        before = len(self.problems)
        self._case_keys(where, raw)
        name = raw.get("name")
        if not isinstance(name, str) or not name.strip():
            self._problem(where, "a case needs a name")
        expect = self._expect(where, raw)
        count = self._count(where, raw, expect)
        columns = self._columns([*where, "columns"], raw.get("columns"))
        rows = self._tables([*where, "rows"], raw.get("rows"))
        if len(self.problems) > before:
            return None
        return Case(str(name), str(expect), count, rows, columns)

    def _expect(self, where: list[str | int], raw: dict[str, Any]) -> Any:
        expect = raw.get("expect")
        if expect not in (self.kind.found, self.kind.nothing):
            self._problem([*where, "expect"], f"expect is {self.kind.found} or {self.kind.nothing}")
        return expect

    def _case_keys(self, where: list[str | int], raw: dict[str, Any]) -> None:
        keys = self.kind.case_keys
        for key in raw:
            if key not in keys:
                guess = util.closest(key, keys)
                meant = f"; did you mean {guess}?" if guess else ""
                self._problem([*where, key], f"{key} is not a case's key{meant}", key=True)

    def _count(self, where: list[str | int], raw: dict[str, Any], expect: Any) -> int | None:
        count = raw.get("count")
        if count is None:
            return None
        if isinstance(count, bool) or not isinstance(count, int) or count < 1:
            self._problem([*where, "count"], f"count is {self.kind.counted}: 1 or more")
            return None
        if expect != self.kind.found:
            self._problem([*where, "count"], f"count goes with expect: {self.kind.found}")
        return count

    def _columns(self, where: list[str | int], raw: Any) -> tuple[str, ...]:
        """The columns a hunt's case says its result must have."""
        if raw is None or "columns" not in self.kind.case_keys:
            return ()
        listed = raw if isinstance(raw, list) else []
        if not listed or not all(isinstance(item, str) and item.strip() for item in listed):
            self._problem(where, "columns is a list of the columns the result must have")
            return ()
        return tuple(listed)

    def _tables(self, where: list[str | int], raw: Any) -> dict[str, list[dict[str, Any]]]:
        if raw is None:
            return {}
        if not isinstance(raw, dict):
            self._problem(where, "rows is a map from a table's name to a list of its rows")
            return {}
        found: dict[str, list[dict[str, Any]]] = {}
        for table, rows in raw.items():
            columns = self.known.get(table)
            if columns is None:
                guess = util.closest(table, self.known)
                meant = f"; did you mean {guess}?" if guess else ""
                self._problem([*where, table], f"there is no table {table}{meant}", key=True)
            elif not isinstance(rows, list):
                self._problem([*where, table], f"{table} holds a list of rows")
            else:
                found[table] = self._rows([*where, table], table, columns, rows)
        return found

    def _rows(
        self, where: list[str | int], table: str, columns: dict[str, str], rows: list[Any]
    ) -> list[dict[str, Any]]:
        found: list[dict[str, Any]] = []
        for index, row in enumerate(rows):
            if not isinstance(row, dict):
                self._problem([*where, index], "a row is a map from a column's name to its value")
                continue
            found.append(self._row([*where, index], table, columns, row))
        return found

    def _row(
        self, where: list[str | int], table: str, columns: dict[str, str], row: dict[str, Any]
    ) -> dict[str, Any]:
        found: dict[str, Any] = {}
        for column, value in row.items():
            kind = columns.get(column)
            if kind is None:
                guess = util.closest(column, columns)
                meant = f"; did you mean {guess}?" if guess else ""
                self._problem([*where, column], f"{table} has no column {column}{meant}", key=True)
                continue
            try:
                found[column] = typed(kind, value)
            except ValueError as exc:
                self._problem([*where, column], f"{table}.{column} is a {kind} column: {exc}")
        return found

    def _problem(self, where: list[str | int], message: str, *, key: bool = False) -> None:
        places = self.scan.places
        line, column = places.at(0, where, key=key) if places else (1, 1)
        self.problems.append(f"{self.path}:{line}:{column}: {message}")


def typed(kind: str, value: Any) -> Any:
    """``value`` from a test, as a column of the Kusto type ``kind`` holds it: a ValueError
    saying how to write it when it does not fit. A time is a ``When``, set when the run
    starts, and null is null in any column."""
    if value is None:
        return None
    return _TYPED.get(kind, _anything)(value)


def _text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, dict | list):
        # Defender holds some JSON in a text column (a Device table's AdditionalFields), which
        # a rule reads with parse_json: the test gives what the column holds.
        raise ValueError('write the JSON as text, in quotes: \'{"Key": "value"}\'')
    raise ValueError("put the value in quotes")


def _whole(bits: int) -> Callable[[Any], int]:
    def whole(value: Any) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"{value!r} is not a whole number")
        if not -(2 ** (bits - 1)) <= value < 2 ** (bits - 1):
            raise ValueError(f"{value} does not fit in {bits} bits")
        return value

    return whole


def _real(value: Any) -> int | float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ValueError(f"{value!r} is not a number")
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError("Kusto takes no infinity or nan from JSON: leave the value out")
    return value


def _boolean(value: Any) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{value!r} is not true or false")
    return value


def _time(value: Any) -> When:
    text = value.strip() if isinstance(value, str) else ""
    if text == "now":
        return When(offset=timedelta())
    if text.startswith("-"):
        try:
            return When(offset=util.parse_duration(text[1:]))
        except InputError:
            raise ValueError(f"{value!r} is not a time: {_TIME_HINT}") from None
    parsed = util.parse_datetime(text) if re.fullmatch(r"\d{4}-\d{2}-\d{2}T.*", text) else None
    if parsed is None:
        raise ValueError(f"{value!r} is not a time: {_TIME_HINT}")
    return When(fixed=parsed)


def _guid(value: Any) -> str:
    if isinstance(value, str) and _GUID.fullmatch(value):
        return value
    raise ValueError(f"{value!r} is not a GUID")


def _timespan(value: Any) -> str:
    if isinstance(value, str) and _TIMESPAN.fullmatch(value):
        return value
    raise ValueError(f"{value!r} is not a timespan: write hh:mm:ss or d.hh:mm:ss")


def _anything(value: Any) -> Any:
    return value


_TYPED: dict[str, Callable[[Any], Any]] = {
    "string": _text,
    "int": _whole(32),
    "long": _whole(64),
    "real": _real,
    "decimal": _real,
    "bool": _boolean,
    "datetime": _time,
    "guid": _guid,
    "timespan": _timespan,
    "dynamic": _anything,
}


def run(
    emulator: KustoEmulator, suite: Sequence[RuleTests], known: schemas.Tables, *, now: datetime
) -> Iterator[CaseResult]:
    """Run every case of every rule in a scratch database holding the tables ``known``,
    yielding how each went, and each problem with a rule or its tests, in order. Times a
    test gives as offsets are counted back from ``now``. Raises ApiError when the emulator
    stops answering, since nothing after would run."""
    with emulator.scratch_database() as database:
        emulator.command(_create_tables(known), database)
        loaded: set[str] = set()
        for rule in suite:
            for problem in rule.problems:
                yield CaseResult(rule.name, "", "", None, None, False, problem)
            if not rule.query or not rule.cases:
                continue
            refused = _refused(emulator, database, rule, known, loaded)
            if refused:
                yield CaseResult(rule.name, "", "", None, None, False, refused)
                continue
            required = schemas.required_columns(rule.query, known) if rule.kind.alerts else []
            for case in rule.cases:
                yield _run_case(emulator, database, rule, case, required, loaded, now, known)


def _create_tables(known: schemas.Tables) -> str:
    tables = []
    for name, columns in known.items():
        listed = ", ".join(f"['{column}']:{kind}" for column, kind in columns.items())
        tables.append(f"{name} ({listed})")
    return ".create tables " + ", ".join(tables)


def _refused(
    emulator: KustoEmulator,
    database: str,
    rule: RuleTests,
    known: schemas.Tables,
    loaded: set[str],
) -> str:
    """Why the engine will not run a rule's query, tried on empty tables, or nothing. A
    mistake in the query fails every case alike, so it is said once, where it is in the
    rule's file, and the cases do not run."""
    _clear(emulator, database, loaded)
    error = _failure(emulator, database, rule.query)
    if error is None:
        return ""
    if rule.excluded:
        # Which is at fault, the query or the line added to it? The query alone says.
        written = _failure(emulator, database, rule.written)
        if written is None:
            source = rule.source or QuerySource(rule.path, 1, 1)
            return query_errors.explain_appended(source, rule.excluded, error)
        error = written
    return _query_failed(rule, error, known)


def _failure(emulator: KustoEmulator, database: str, query: str) -> ApiError | None:
    """The engine's refusal of ``query``, or nothing when it runs."""
    try:
        emulator.query(query, database)
    except ApiError as exc:
        if exc.status is None:
            raise
        return exc
    return None


def _query_failed(rule: RuleTests, error: ApiError, known: schemas.Tables) -> str:
    """The engine's reason for refusing a rule's query, placed in the rule's file: by the
    query as it is written there, which the line its exclusions append comes after."""
    source = rule.source or QuerySource(rule.path, 1, 1)
    return query_errors.explain(source, rule.written or rule.query, error, known)


def _run_case(
    emulator: KustoEmulator,
    database: str,
    rule: RuleTests,
    case: Case,
    required: list[str],
    loaded: set[str],
    now: datetime,
    known: schemas.Tables,
) -> CaseResult:
    def failed(detail: str) -> CaseResult:
        return CaseResult(rule.name, case.name, case.expect, case.count, None, False, detail)

    try:
        _load(emulator, database, case, loaded, now)
    except ApiError as exc:
        if exc.status is None:
            raise
        return failed(f"the rows could not be loaded: {query_errors.reason(exc)}")
    try:
        result = emulator.query(rule.query, database)
    except ApiError as exc:
        if exc.status is None:
            raise
        return failed(_query_failed(rule, exc, known))
    passed, detail = verdict(case, required, rule.mapped, result.columns, len(result.rows))
    return CaseResult(
        rule.name, case.name, case.expect, case.count, len(result.rows), passed, detail
    )


def _load(
    emulator: KustoEmulator, database: str, case: Case, loaded: set[str], now: datetime
) -> None:
    """Empty the tables an earlier case filled, then load this case's rows."""
    _clear(emulator, database, loaded)
    for table, rows in case.rows.items():
        if not rows:
            continue
        lines = "\n".join(json.dumps(_ingested(row, now)) for row in rows)
        emulator.command(
            f".ingest inline into table {table} with (format='multijson') <| {lines}", database
        )
        loaded.add(table)


def _clear(emulator: KustoEmulator, database: str, loaded: set[str]) -> None:
    """Empty the tables an earlier case filled."""
    for table in sorted(loaded):
        emulator.command(f".clear table {table} data", database)
    loaded.clear()


def _ingested(row: Mapping[str, Any], now: datetime) -> dict[str, Any]:
    return {
        column: value.at(now) if isinstance(value, When) else value for column, value in row.items()
    }


def verdict(
    case: Case, required: list[str], mapped: list[str], columns: list[str], rows: int
) -> tuple[bool, str]:
    """Whether a case passed, given the columns and number of rows its query returned, and
    why not. ``required`` are the columns Defender needs; ``mapped`` those the rule maps;
    and the case's own ``columns`` those a hunt's result must have."""
    problems = [
        f"the result has no {column}, which Defender needs to raise the alert"
        for column in required
        if column not in columns
    ]
    problems += [
        f"the result has no {column}, which the rule maps"
        for column in mapped
        if column not in columns and column not in required
    ]
    problems += [
        f"the result has no {column}, which the case expects"
        for column in case.columns
        if column not in columns
    ]
    expected = _expected(case, rows)
    if expected:
        problems.insert(0, expected)
    return not problems, "; ".join(problems)


def _expected(case: Case, rows: int) -> str:
    """What was wrong with how many rows the query returned, or nothing."""
    if case.expect == NO_ALERT:
        return f"it alerted: the query returned {_rows(rows)}" if rows else ""
    if case.expect == NO_ROWS:
        return f"the query returned {_rows(rows)}, where the test expects none" if rows else ""
    if not rows:
        alerted = "no alert: " if case.expect == ALERT else ""
        return f"{alerted}the query returned no rows"
    if case.count is not None and rows != case.count:
        return f"the query returned {_rows(rows)}, where the test expects {case.count}"
    return ""


def _rows(count: int) -> str:
    return "1 row" if count == 1 else f"{count} rows"
