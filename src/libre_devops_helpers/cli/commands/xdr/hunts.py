"""``xdr hunts test``: run hunting queries kept as files against test rows in the Kusto
emulator.

A hunt is a YAML file whose ``query`` holds its KQL, and whatever else a team keeps with it
(the question it answers, what to do with its rows). Its tests are a file of the same name
under the tests folder, read and run as a detection rule's are (detection_tests.py), but a
case expects rows or none, and the result need not have the columns an alert needs. Nothing
here signs in or reaches a tenant: the only engine is a Kusto emulator on this machine.
"""

from pathlib import Path
from typing import Annotated

import typer

from libre_devops_helpers.cli.commands.xdr.detection_tests import (
    CaseOption,
    EngineOption,
    SuiteFolderOption,
    TablesOption,
    run_suite,
)
from libre_devops_helpers.cli.options import OutputOption, SortOption, UniqueOption
from libre_devops_helpers.cli.render import Output
from libre_devops_helpers.microsoft.detections import testing
from libre_devops_helpers.microsoft.detections.emulator import DEFAULT_ENGINE

hunts_app = typer.Typer(
    rich_markup_mode="markdown",
    name="hunts",
    help="Hunting queries kept as YAML files: test them offline in the Kusto emulator.",
    no_args_is_help=True,
)


def register(app: typer.Typer) -> None:
    """Add the ``hunts`` commands to ``app`` (the ``xdr`` group)."""
    app.add_typer(hunts_app)


@hunts_app.command("test")
def run_hunt_tests(
    ctx: typer.Context,
    paths: Annotated[
        list[Path] | None,
        typer.Argument(
            metavar="[PATH]...",
            help="Hunt files, or folders of them, searched to any depth. Default: hunts.",
            show_default=False,
        ),
    ] = None,
    tests_folder: SuiteFolderOption = Path("tests"),
    table_files: TablesOption = None,
    case_names: CaseOption = None,
    engine: EngineOption = DEFAULT_ENGINE,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Test hunting queries in the Kusto emulator: each case's rows in, the hunt's rows out.

    A hunt is a YAML file whose query key holds its KQL; anything else in it is yours. Each
    hunt's test file, of the same name under the tests folder, lists cases, each with rows
    for Defender's tables and what the hunt should return on them: expect rows or no_rows,
    with count for exactly how many, and columns for those the result must have. A case
    runs alone: its rows are loaded into a scratch database, the hunt's query runs, and the
    case passes when it returns what the case says.

    A hunt may summarise, so unlike a detection rule its result need not have the columns
    Defender needs to raise an alert. Everything else is as `detections test` does it: a
    hunt with no tests, anything wrong in a test file and a query the engine refuses fail,
    each at its line and column.

    To run a hunt in the tenant, pipe its query, from `yaml get FILE query`, to `xdr hunt`.

    Exits 3 when a case fails, and 1 when the emulator cannot be reached.
    """
    run_suite(
        ctx,
        testing.HUNT,
        paths or [Path("hunts")],
        tests_folder,
        table_files or [],
        case_names or [],
        engine,
        output,
    )
