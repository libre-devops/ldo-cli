"""``copilot test``: run the KQL in Copilot agents (``.kql`` files, and Security Copilot
manifests' KQL skills) against test rows in the Kusto emulator. Nothing here signs in or
reaches a tenant: the only engine is a Kusto emulator on this machine."""

from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer

from libre_devops_helpers.cli.commands.xdr.detection_tests import (
    CaseOption,
    EngineOption,
    SuiteFolderOption,
    show_results,
)
from libre_devops_helpers.cli.options import OutputOption, SortOption, UniqueOption, get_runtime
from libre_devops_helpers.cli.render import Output
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.microsoft.copilot import kql_tests
from libre_devops_helpers.microsoft.detections import tables, testing
from libre_devops_helpers.microsoft.detections.emulator import DEFAULT_ENGINE, KustoEmulator

TablesOption = Annotated[
    list[Path] | None,
    typer.Option(
        "--tables",
        help="Tables of your own, or replacing a built-in one: a JSON file such as "
        '{"MyTable": [{"name": "TimeGenerated", "type": "datetime"}]}, or '
        '{"tables": {"MyTable": {"TimeGenerated": "datetime"}}}. Repeatable.',
        dir_okay=False,
    ),
]
TargetOption = Annotated[
    str,
    typer.Option(
        "--target",
        help="The tables a .kql file runs on: defender, sentinel (a workspace's), or none "
        "(only --tables). auto decides by the file's name (alerts.sentinel.kql), then the "
        "tables it names. A skill runs on its Target's.",
    ),
]


def register(app: typer.Typer) -> None:
    """Add ``test`` to ``app`` (the ``copilot`` group)."""
    app.command("test")(run_tests)


def run_tests(
    ctx: typer.Context,
    paths: Annotated[
        list[Path],
        typer.Argument(
            metavar="PATH...",
            help=".kql files, Security Copilot manifests, or folders of them, searched to "
            "any depth.",
            show_default=False,
        ),
    ],
    tests_folder: SuiteFolderOption = Path("tests"),
    table_files: TablesOption = None,
    target: TargetOption = kql_tests.AUTO,
    case_names: CaseOption = None,
    engine: EngineOption = DEFAULT_ENGINE,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Test Copilot agents' KQL in the Kusto emulator: each case's rows in, its result out.

    Each query's tests are the file of its name under the tests folder: a .kql file's
    stem, or a KQL skill's Name. A case gives the rows for the tables the query reads,
    values for its placeholders in inputs (a skill's DefaultValue fills one a case leaves
    out), and what to expect: rows or no_rows, optionally how many (count), the columns
    the result must have, and output, rows the result must hold, each matched on the
    columns it gives. A case runs alone, on its own rows, in a scratch database.

    A query runs on the tables of the product it targets: a skill's Target, or for a .kql
    file --target, its name or the tables it names. Defender's advanced hunting tables and
    a Sentinel workspace's (with Defender's as its connector writes them there) are built
    in; --tables adds your own. A placeholder that is not an input, such as
    dataset:X, means the query is not rendered yet, and is a failure.

    The emulator is Microsoft's Kusto engine in a container. Starting it accepts
    Microsoft's licence for it: `docker run -d -e ACCEPT_EULA=Y -p 8080:8080
    mcr.microsoft.com/azuredataexplorer/kustainer-linux:latest` (or podman run).

    Exits 3 when a case fails, and 1 when the emulator cannot be reached.
    """
    if target not in kql_tests.TARGETS:
        raise InputError(
            f"--target {target} is not one of {', '.join(kql_tests.TARGETS)}",
            hint="give defender, sentinel, none, or auto",
        )
    extra: tables.Tables = {}
    for path in table_files or []:
        extra |= tables.read_tables(path)
    queries = kql_tests.find(paths, target=target)
    if not queries:
        raise InputError("there are no queries to test", hint="name .kql files or manifests")
    groups = kql_tests.load(queries, tests_folder, extra, cases=case_names or [])
    now = datetime.now(UTC)
    results: list[testing.CaseResult] = []
    with KustoEmulator.create(engine, session=get_runtime(ctx).session) as emulator:
        emulator.version()
        for known, suite in groups:
            results += testing.run(emulator, suite, known, now=now)
    show_results(kql_tests.KIND, len(queries), results, output)
