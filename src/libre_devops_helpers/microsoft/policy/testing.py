"""Test Azure Policy definitions offline: evaluate each definition against the resources its
test file gives, and check each outcome is the one the case expects.

A definition is a JSON or YAML file (``definitions.load`` reads every shape). Its tests are a
YAML file with the same name anywhere under the tests folder, so the names must be unique::

    parameters:                    # optional: values for every case
      effect: Deny
    cases:
      - name: A storage account open to the internet
        description: why it should be denied   # optional
        resource:                  # as Resource Manager returns it
          type: Microsoft.Storage/storageAccounts
          name: stapp
          properties: {publicNetworkAccess: Enabled}
        parameters: {}             # optional: values for this case, over the file's
        related: []                # optional: what an IfNotExists effect looks for
        request: {}                # optional: what requestContext() gives
        expect: Deny               # an effect, compliant, not_applicable or failed

Public API::

    from libre_devops_helpers.microsoft.policy import testing

    suite = testing.load(testing.find_definitions([Path("definitions")]), Path("tests"))
    for result in testing.run(suite, catalogue, now=datetime.now(UTC)):
        print(result.definition, result.case, result.passed, result.detail)
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from libre_devops_helpers.core import yaml_reader
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.core.text_files import read_text
from libre_devops_helpers.microsoft.policy import definitions
from libre_devops_helpers.microsoft.policy.aliases import Catalogue
from libre_devops_helpers.microsoft.policy.definitions import Definition
from libre_devops_helpers.microsoft.policy.evaluation import (
    COMPLIANT,
    EFFECTS,
    FAILED,
    NOT_APPLICABLE,
    Result,
    Settings,
    evaluate,
)
from libre_devops_helpers.microsoft.policy.resources import Resource

DEFINITION_SUFFIXES = (".json", ".yaml", ".yml")
TEST_SUFFIXES = (".yaml", ".yml")
FILE_KEYS = ("parameters", "cases")
CASE_KEYS = ("name", "description", "resource", "parameters", "related", "request", "expect")
OUTCOMES = {
    **{name.lower(): name for name in (COMPLIANT, NOT_APPLICABLE, FAILED)},
    **EFFECTS,
}


@dataclass(frozen=True)
class Case:
    """One test case: what to evaluate, and the outcome expected."""

    name: str
    resource: Any
    expect: str
    parameters: Mapping[str, Any] = field(default_factory=dict)
    related: Sequence[Any] = ()
    request: Mapping[str, Any] = field(default_factory=dict)
    where: str = ""


@dataclass
class Tested:
    """A definition and its test cases, or what stops it being tested."""

    definition: Definition | None
    path: Path
    tests: Path | None = None
    cases: list[Case] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)

    @property
    def name(self) -> str:
        """The definition's name, or its file's when it could not be read."""
        return self.definition.name if self.definition is not None else self.path.stem


@dataclass(frozen=True)
class CaseResult:
    """What one case found: the outcome, whether it was the one expected, and why not."""

    definition: str
    case: str
    expected: str
    outcome: str
    passed: bool
    detail: str = ""
    where: str = ""
    result: Result | None = None


def find_definitions(paths: Iterable[Path]) -> list[Path]:
    """Every definition file given, or under a folder given, in order. Raises ``InputError``
    for a path that is neither, and for no files at all."""
    found: list[Path] = []
    for path in paths:
        if path.is_dir():
            found.extend(
                sorted(
                    item for item in path.rglob("*") if item.suffix.lower() in DEFINITION_SUFFIXES
                )
            )
        elif path.is_file():
            found.append(path)
        else:
            raise InputError(f"{path} is neither a file nor a folder")
    if not found:
        raise InputError("no definition files (.json, .yaml or .yml) were found")
    return found


def find_tests(folder: Path) -> dict[str, Path]:
    """Every test file under ``folder``, by its name in lower case. Raises ``InputError`` for
    a folder that is not one, and for two files of one name."""
    if not folder.is_dir():
        raise InputError(f"{folder} is not a folder of test files")
    found: dict[str, Path] = {}
    for path in sorted(folder.rglob("*")):
        if path.suffix.lower() not in TEST_SUFFIXES:
            continue
        key = path.stem.lower()
        if key in found:
            raise InputError(
                f"{found[key]} and {path} have one name, so neither can be matched to a definition",
                hint="a definition is named by its file: give each test file its definition's name",
            )
        found[key] = path
    return found


def load(paths: Sequence[Path], tests_folder: Path) -> list[Tested]:
    """Each definition with its cases, read from the test file of its name. A definition
    that cannot be read, has no tests, or whose tests have problems carries them."""
    tests = find_tests(tests_folder)
    suite: list[Tested] = []
    for path in paths:
        tested = _definition(path)
        test_file = tests.get(path.stem.lower())
        if test_file is None:
            tested.problems.append(f"no test file named {path.stem}.yaml under {tests_folder}")
        elif tested.definition is not None:
            tested.tests = test_file
            tested.cases, problems = read_cases(test_file, tested.definition)
            tested.problems.extend(problems)
        suite.append(tested)
    return suite


def _definition(path: Path) -> Tested:
    try:
        return Tested(definitions.load(path), path)
    except InputError as error:
        return Tested(None, path, problems=[str(error)])


def read_cases(path: Path, definition: Definition) -> tuple[list[Case], list[str]]:
    """The cases in the test file ``path``, and what is wrong with it, each with its place."""
    scanned = yaml_reader.scan(read_text(path).text)
    if scanned.error is not None or scanned.places is None:
        return [], [f"{path}: {scanned.error}"]
    places = scanned.places
    document = scanned.documents[0]

    def where(*at: str | int) -> str:
        line, column = places.at(0, at)
        return f"{path}:{line}:{column}"

    if not isinstance(document, Mapping) or not isinstance(document.get("cases"), list):
        return [], [f"{path}: a test file is a map with a list of cases"]
    problems = [
        f"{where(key)}: {key!r} is not a key of a test file"
        for key in document
        if key not in FILE_KEYS
    ]
    shared = document.get("parameters") or {}
    if not isinstance(shared, Mapping):
        problems.append(f"{where('parameters')}: parameters is a map of names and values")
        shared = {}
    cases: list[Case] = []
    names: set[str] = set()
    for number, raw in enumerate(document["cases"]):
        case, found = _case(raw, shared, lambda *at, n=number: where("cases", n, *at))
        problems.extend(found)
        if case is None:
            continue
        if case.name.casefold() in names:
            problems.append(f"{case.where}: another case is named {case.name!r}")
        names.add(case.name.casefold())
        cases.append(case)
    if not cases and not problems:
        problems.append(f"{path}: the file has no cases")
    return cases, problems


def _case(raw: Any, shared: Mapping[str, Any], where: Any) -> tuple[Case | None, list[str]]:
    if not isinstance(raw, Mapping):
        return None, [f"{where()}: a case is a map"]
    problems = [
        f"{where(key)}: {key!r} is not a key of a case" for key in raw if key not in CASE_KEYS
    ]
    for key in ("name", "resource", "expect"):
        if key not in raw:
            problems.append(f"{where()}: the case has no {key}")
    expect = OUTCOMES.get(str(raw.get("expect", "")).lower())
    if "expect" in raw and expect is None:
        problems.append(
            f"{where('expect')}: expect is an effect, compliant, not_applicable or failed, "
            f"not {raw.get('expect')!r}"
        )
    parameters = _given(raw, "parameters", {})
    related = _given(raw, "related", [])
    request = _given(raw, "request", {})
    if (
        not isinstance(parameters, Mapping)
        or not isinstance(related, list)
        or not isinstance(request, Mapping)
    ):
        problems.append(f"{where()}: parameters and request are maps, related is a list")
    if problems or expect is None:
        return None, problems
    case = Case(
        name=str(raw["name"]),
        resource=raw["resource"],
        expect=expect,
        parameters={**shared, **parameters},
        related=related,
        request=request,
        where=where(),
    )
    return case, []


def _given(raw: Mapping[str, Any], key: str, empty: Any) -> Any:
    # A key left empty (``related:``) is the empty value; one given is kept, to be checked.
    value = raw.get(key)
    return empty if value is None else value


def run(
    suite: Iterable[Tested],
    catalogue: Catalogue,
    *,
    now: datetime,
    only: str | None = None,
) -> Iterator[CaseResult]:
    """Each case's result, in order, or a failing result for each problem. With ``only``,
    just the cases of that name (in any case)."""
    for tested in suite:
        for problem in tested.problems:
            yield CaseResult(tested.name, "", "", "", False, problem)
        if tested.definition is None:
            continue
        for case in tested.cases:
            if only is not None and case.name.casefold() != only.casefold():
                continue
            yield run_case(tested.definition, case, catalogue, now=now)


def run_case(
    definition: Definition, case: Case, catalogue: Catalogue, *, now: datetime
) -> CaseResult:
    """What one case finds: its outcome, against the one it expects."""
    try:
        values = definitions.resolve_parameters(definition, case.parameters)
        resource = Resource.from_json(case.resource, source=f"{case.where} the resource")
        related = [
            Resource.from_json(item, source=f"{case.where} related resource {number + 1}")
            for number, item in enumerate(case.related)
        ]
        settings = Settings(values, catalogue, now, related, case.request, explain=True)
        result = evaluate(definition, resource, settings)
    except InputError as error:
        detail = f"{error} ({error.hint})" if error.hint else str(error)
        return CaseResult(
            definition.name, case.name, case.expect, "error", False, detail, case.where
        )
    passed = result.outcome == case.expect
    detail = "" if passed else result.reason
    return CaseResult(
        definition.name, case.name, case.expect, result.outcome, passed, detail, case.where, result
    )
