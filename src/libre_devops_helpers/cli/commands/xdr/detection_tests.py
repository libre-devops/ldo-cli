"""``xdr detections test``: run custom detection rules against test rows in the Kusto emulator.

The rules are YAML files for terraform-msgraph-xdr-custom-detection-rules; each has a test
file of the same name under the tests folder. Nothing here signs in or reaches a tenant: the
only engine is a Kusto emulator on this machine.
"""

from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer

from libre_devops_helpers.cli import render
from libre_devops_helpers.cli.exits import ATTENTION
from libre_devops_helpers.cli.options import OutputOption, SortOption, UniqueOption, get_runtime
from libre_devops_helpers.cli.render import Cell, Output
from libre_devops_helpers.core import brand
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.microsoft.detections import exclusions, tables, testing
from libre_devops_helpers.microsoft.detections.emulator import DEFAULT_ENGINE, KustoEmulator


def register(app: typer.Typer) -> None:
    """Add ``test`` to ``app`` (the ``detections`` group)."""
    app.command("test")(run_tests)


SuiteFolderOption = Annotated[
    Path,
    typer.Option(
        "--tests",
        help="The folder of test files: each one's is the file of its name, at any depth.",
        file_okay=False,
    ),
]
TablesOption = Annotated[
    list[Path] | None,
    typer.Option(
        "--tables",
        help="Tables of your own, or replacing one of Defender's: a JSON file such as "
        '{"tables": {"MyTable": {"Timestamp": "datetime"}}}. Repeatable.',
        dir_okay=False,
    ),
]
CaseOption = Annotated[
    list[str] | None,
    typer.Option("--case", help="Only the cases of this name. Repeatable."),
]
ExclusionsOption = Annotated[
    list[Path] | None,
    typer.Option(
        "--exclusions",
        metavar="PATH",
        help="Exclusion files, or folders of them: each rule runs with those in force "
        "applied, as it is deployed. Repeatable.",
        show_default=False,
    ),
]
EngineOption = Annotated[
    str,
    typer.Option(
        "--engine",
        envvar=brand.env_var("KUSTO_ENGINE"),
        help="The Kusto emulator's address. It must be on this machine.",
    ),
]


def run_tests(
    ctx: typer.Context,
    paths: Annotated[
        list[Path] | None,
        typer.Argument(
            metavar="[PATH]...",
            help="Rule files, or folders of them, searched to any depth. Default: rules.",
            show_default=False,
        ),
    ] = None,
    tests_folder: SuiteFolderOption = Path("tests"),
    table_files: TablesOption = None,
    case_names: CaseOption = None,
    exclusion_paths: ExclusionsOption = None,
    engine: EngineOption = DEFAULT_ENGINE,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Test custom detection rules in the Kusto emulator: each case's rows in, its alert out.

    Each rule's test file lists cases, each with rows for Defender's tables and whether the
    rule should alert on them. A case runs alone: its rows are loaded into a scratch
    database, the rule's query runs, and the case passes when it alerts (or not) as
    expected and its result has the columns Defender needs and the rule maps. A rule with
    no tests, and anything wrong in a test file (with its line and column), fail too.

    Each rule's query runs once on empty tables before its cases. A query the engine
    refuses is one failure for its rule, at its line and column in the rule's file (with
    the column or table meant, for a misspelt one), and its cases do not run.

    With --exclusions, each rule runs as the Terraform module deploys it: with a where
    appended leaving out what the exclusions in force today say, so a case shows whether
    an exclusion hides an alert it should not. One past its date is not applied. An
    exclusion file that cannot be read stops the run; xdr detections check --exclusions
    says what else is wrong with them.

    The emulator is Microsoft's Kusto engine in a container. Starting it accepts
    Microsoft's licence for it: `docker run -d -e ACCEPT_EULA=Y -p 8080:8080
    mcr.microsoft.com/azuredataexplorer/kustainer-linux:latest` (or podman run).

    Exits 3 when a case fails, and 1 when the emulator cannot be reached.
    """
    run_suite(
        ctx,
        testing.DETECTION,
        paths or [Path("rules")],
        tests_folder,
        table_files or [],
        case_names or [],
        engine,
        output,
        excluded=_exclusions(exclusion_paths or []),
    )


def _exclusions(paths: list[Path]) -> list[exclusions.Exclusion]:
    """The exclusions in the files ``paths`` names: an InputError at the first problem."""
    if not paths:
        return []
    loaded = exclusions.read(testing.find_rules(paths, what="exclusion files"))
    if loaded.errors:
        path, note = loaded.errors[0]
        raise InputError(
            f"{path}:{note.line}:{note.column}: {note.message}",
            hint=f"run {brand.command('xdr detections check --exclusions')} to see every problem",
        )
    return loaded.exclusions


def run_suite(
    ctx: typer.Context,
    kind: testing.Kind,
    paths: list[Path],
    tests_folder: Path,
    table_files: list[Path],
    case_names: list[str],
    engine: str,
    output: Output,
    *,
    excluded: list[exclusions.Exclusion] | None = None,
) -> None:
    """Run the tests of the files ``paths`` names, rules or hunts as ``kind`` says, in the
    emulator at ``engine``, each rule with the exclusions ``excluded`` in force applied, and
    show how each case went: exits 3 when one failed."""
    known = tables.defender_tables()
    for path in table_files:
        known |= tables.read_tables(path)
    found = testing.find_rules(paths)
    if not found:
        raise InputError(
            f"there are no {kind.noun} files to test", hint=f"name {kind.noun} files or a folder"
        )
    now = datetime.now(UTC)
    suite = testing.load(
        found,
        tests_folder,
        known,
        cases=case_names,
        kind=kind,
        excluded=excluded or [],
        today=now.date(),
    )
    if excluded:
        tuned = sum(1 for rule in suite if rule.excluded)
        in_force = len(exclusions.active(excluded, now.date()))
        render.note(f"{in_force} exclusion(s) in force, applied to {tuned} rule(s)")
    with KustoEmulator.create(engine, session=get_runtime(ctx).session) as emulator:
        emulator.version()
        results = list(testing.run(emulator, suite, known, now=now))
    show_results(kind, len(suite), results, output)


def show_results(
    kind: testing.Kind, tested: int, results: list[testing.CaseResult], output: Output
) -> None:
    """Show how each case of the ``tested`` rules (or hunts, or queries) went, a row each:
    exits 3 when one failed."""
    render.emit(
        output,
        [kind.noun.upper(), "CASE", "EXPECT", "ROWS", "RESULT", "DETAIL"],
        [_row(result) for result in results],
        [_record(kind, result) for result in results],
    )
    failed = [result for result in results if not result.passed]
    passed = len(results) - len(failed)
    render.note(f"{tested} {kind.nouns}: {passed} passed, {len(failed)} failed")
    if failed:
        raise typer.Exit(ATTENTION)


def _row(result: testing.CaseResult) -> list[Cell]:
    expect = result.expect.replace("_", " ")
    if result.count is not None:
        expect += f" ({result.count})"
    return [
        result.rule,
        result.case or "-",
        expect or "-",
        "-" if result.rows is None else str(result.rows),
        ("pass", "green") if result.passed else ("fail", "red"),
        result.detail,
    ]


def _record(kind: testing.Kind, result: testing.CaseResult) -> dict[str, object]:
    return {
        kind.noun: result.rule,
        "case": result.case or None,
        "expect": result.expect or None,
        "count": result.count,
        "rows": result.rows,
        "passed": result.passed,
        "detail": result.detail or None,
    }
