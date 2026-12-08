"""``xdr detections check``: check custom detection rules offline, before they are deployed.

Each continuous rule (frequency PT0S) is checked against the limits Defender runs a rule
continuously within (microsoft.detections.continuous). Nothing here signs in, reaches a
tenant or needs the Kusto emulator: the rules are only read.
"""

from pathlib import Path
from typing import Annotated

import typer

from libre_devops_helpers.cli import documents
from libre_devops_helpers.cli.exits import ATTENTION
from libre_devops_helpers.cli.options import OutputOption, SortOption, UniqueOption
from libre_devops_helpers.cli.render import Output
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.microsoft.detections import continuous, testing


def register(app: typer.Typer) -> None:
    """Add ``check`` to ``app`` (the ``detections`` group)."""
    app.command("check")(check_rules)


def check_rules(
    paths: Annotated[
        list[Path] | None,
        typer.Argument(
            metavar="[PATH]...",
            help="Rule files, or folders of them, searched to any depth. Default: rules.",
            show_default=False,
        ),
    ] = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Check custom detection rules offline: each continuous rule against the limits
    Defender runs a rule continuously within.

    A continuous rule (frequency: PT0S, near real time) runs on each event as it arrives,
    so Defender runs one only when its query works on one event at a time. Microsoft lists
    the limits, and each is checked here: one table from its list, read first, as the
    Terraform module also requires (so no let before it); only the operators where,
    extend, project, parse, parse-kv, project-away and project-rename, and the functions
    Azure Monitor's transformations allow (so no summarize, join or union, and no
    has_any, has_all or in~, with what to write instead); no comments; a regular
    expression written in the query as a quoted string, not verbatim (@"..."); and not
    EmailEvents' LatestDeliveryLocation or LatestDeliveryAction.

    Each problem is placed at its line and column in the rule's file. A rule on a schedule
    may use all of KQL and is not checked. Nothing signs in, and the Kusto emulator is not
    needed.

    Exits 3 on a problem, so a build step can gate on it, e.g. ldo xdr detections check
    rules.
    """
    rule_paths = testing.find_rules(paths or [Path("rules")])
    if not rule_paths:
        raise InputError("there are no rule files to check", hint="name rule files or a folder")
    checks = [continuous.check_rule(path) for path in rule_paths]
    found = [(check.path, note) for check in checks for note in check.notes]
    running = sum(1 for check in checks if check.continuous)
    counted = f"{len(checks)} rule file(s), {running} continuous"
    errors, _warnings = documents.check_table(found, len(checks), output, counted=counted)
    if errors:
        raise typer.Exit(ATTENTION)
