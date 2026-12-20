"""``copilot validate``: check Microsoft 365 Copilot app packages, skills, Security Copilot
manifests and Security Store packages offline, against Microsoft's schemas and documented
rules. Nothing is sent anywhere."""

from pathlib import Path
from typing import Annotated, Any

import typer

from libre_devops_helpers.cli import render
from libre_devops_helpers.cli.exits import ATTENTION
from libre_devops_helpers.cli.options import OutputOption, SortOption, UniqueOption
from libre_devops_helpers.cli.render import Cell, Output
from libre_devops_helpers.microsoft.copilot import findings, validation
from libre_devops_helpers.microsoft.copilot.findings import Finding

_HEADERS = ["LEVEL", "FILE", "PATH", "RULE", "MESSAGE"]
_COLOURS = {findings.FAIL: "red", findings.WARN: "yellow", findings.INFO: None}


def register(app: typer.Typer) -> None:
    """Add ``validate`` to ``app`` (the ``copilot`` group)."""
    app.command("validate")(validate)


def validate(
    paths: Annotated[
        list[Path],
        typer.Argument(
            metavar="PATH...",
            help="App packages (folders or zips), skill folders or zips, Security Copilot "
            "manifests, Security Store zips, or folders holding any of them.",
            show_default=False,
        ),
    ],
    store: Annotated[
        bool,
        typer.Option(
            "--store",
            help="Add the store rules: Marketplace policy 1140.9 for Microsoft 365 Copilot, "
            "the Security Store's review for Security Copilot.",
        ),
    ] = False,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Check Copilot agents offline: Microsoft 365 Copilot app packages and the declarative
    agents, API plugins and skills in them, Security Copilot manifests, and Security Store
    packages.

    Each path is a folder, a zip or a file, and is checked as what it turns out to be. A
    folder that is none of them is searched for them, so a folder of agents is checked
    whole. An app package is checked against Microsoft's schemas for the versions it
    declares (app manifest 1.19 to 1.31, declarative agent 1.6 to 1.9, API plugin 2.1 to
    2.4) and the rules the schemas leave out: icon sizes, versions, the files it names. A
    Security Copilot manifest, which has no published schema, is checked against the
    rules in Microsoft's reference; where Microsoft writes a key two ways, either is taken
    and an INFO says which was found.

    Each finding is a FAIL, a WARN or an INFO, with its file and the JSON path in it.
    Exits 3 when any is a FAIL.
    """
    found = validation.validate(paths, store=store)
    render.emit(
        output,
        _HEADERS,
        [_row(finding) for finding in found],
        [_record(finding) for finding in found],
    )
    counts = {level: sum(1 for one in found if one.level == level) for level in findings.LEVELS}
    summary = ", ".join(f"{count} {level}" for level, count in counts.items())
    render.note(f"{summary} ({'with' if store else 'without'} the store rules)")
    if findings.failed(found):
        raise typer.Exit(ATTENTION)


def _row(finding: Finding) -> list[Cell]:
    return [
        (finding.level, _COLOURS.get(finding.level)),
        finding.file,
        finding.path or "-",
        finding.rule,
        finding.message,
    ]


def _record(finding: Finding) -> dict[str, Any]:
    return {
        "level": finding.level,
        "file": finding.file,
        "path": finding.path or None,
        "rule": finding.rule,
        "message": finding.message,
    }
