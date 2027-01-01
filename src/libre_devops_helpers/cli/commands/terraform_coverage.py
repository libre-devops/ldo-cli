"""``terraform coverage``: a module's resources held against the schema of their providers,
for the arguments and blocks the module does not expose."""

from pathlib import Path
from typing import Annotated, Any

import typer

from libre_devops_helpers.cli import render
from libre_devops_helpers.cli.exits import ATTENTION
from libre_devops_helpers.cli.options import OutputOption, SortOption, UniqueOption, get_runtime
from libre_devops_helpers.cli.render import Output
from libre_devops_helpers.terraform import coverage, require_formatter


def register(terraform_app: typer.Typer) -> None:
    """Add the ``coverage`` command to the ``terraform`` group."""
    terraform_app.command("coverage")(check)


def check(
    ctx: typer.Context,
    folders: Annotated[
        list[Path] | None,
        typer.Argument(metavar="[FOLDER]...", help="Module folders; the current one by default."),
    ] = None,
    schema: Annotated[
        Path | None,
        typer.Option(
            "--schema",
            metavar="FILE",
            help="The provider schema, as terraform providers schema -json writes it, for "
            "every folder. Default: terraform, or tofu, is asked in each folder.",
            show_default=False,
        ),
    ] = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Check that a module exposes every argument and block of the resources it manages.

    Each resource in a folder's own .tf files is held against the schema of its provider. An
    argument or a nested block the module never sets is missing, and so is a timeouts block
    the resource could have. A deprecated argument it still sets, and one the provider does
    not have, are found too; a deprecated one it leaves out is as it should be.

    A gap left on purpose goes in the folder's .schema-coverage.yaml, under exclusions, with a
    path (the resource type, then the argument or block, with nested blocks separated by
    dots) and a reason. An entry that is no gap any more is found as well.

    Without --schema, terraform (or OpenTofu's tofu) must be on PATH and each folder
    initialised already: nothing here runs terraform init. With it, no tool is needed, and
    the versions of the providers are not known. The files are only read.

    Exits 3 when it finds anything, so a pipeline can gate on it.
    """
    runtime = get_runtime(ctx)
    given = coverage.load_schema(schema) if schema is not None else None
    tool = (
        None
        if given is not None
        else require_formatter(which=runtime.find_command, runner=runtime.command_runner)
    )
    reports = []
    for folder in folders or [Path(".")]:
        held = given if tool is None else coverage.dump_schema(tool, folder)
        reports.append(coverage.check(folder, held or coverage.Schema()))
    problems = [(report, problem) for report in reports for problem in report.problems]
    render.emit(
        output,
        ["FILE", "RESOURCE", "KIND", "PATH", "WHAT TO DO"],
        [_row(problem) for _report, problem in problems],
        [_record(report, problem) for report, problem in problems],
    )
    for report in reports:
        _notes(report, several=len(reports) > 1)
    if problems:
        raise typer.Exit(ATTENTION)


def _row(problem: coverage.Problem) -> list[render.Cell]:
    kind: render.Cell = (problem.kind, "yellow")
    return [_place(problem), problem.resource or "-", kind, problem.path, problem.message]


def _place(problem: coverage.Problem) -> str:
    """Where it is: the file, with ``:line`` after it when there is one."""
    return str(problem.file) if problem.line is None else f"{problem.file}:{problem.line}"


def _record(report: coverage.Report, problem: coverage.Problem) -> dict[str, Any]:
    return {
        "module": str(report.folder),
        "file": str(problem.file),
        "line": problem.line,
        "resource": problem.resource,
        "kind": problem.kind,
        "path": problem.path,
        "provider": problem.provider,
        "provider_version": report.providers.get(problem.provider or ""),
        "message": problem.message,
    }


def _notes(report: coverage.Report, *, several: bool) -> None:
    """What could not be checked, which providers the module was held against, and the
    check in one line: each with the folder before it when there are ``several``."""
    before = f"{report.folder}: " if several else ""
    for warning in report.warnings:
        render.warn(f"{before}{warning}")
    if report.providers:
        held = ", ".join(
            f"{address} {version or '(version not known)'}"
            for address, version in report.providers.items()
        )
        render.note(f"{before}held against {held}")
    render.note(f"{before}{report.summary}")
