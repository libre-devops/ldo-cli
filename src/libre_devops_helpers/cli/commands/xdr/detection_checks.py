"""``xdr detections check``: check custom detection rules offline, before they are deployed.

Each continuous rule (frequency PT0S) is checked against the limits Defender runs a rule
continuously within, and given Defender's lists of action types, each ActionType value a rule
or hunt compares (microsoft.detections.checks); given exclusions, each is checked against the
rules (microsoft.detections.exclusions). Nothing here signs in, reaches a tenant or needs the
Kusto emulator: the files are only read.
"""

from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer

from libre_devops_helpers.cli import documents
from libre_devops_helpers.cli.exits import ATTENTION
from libre_devops_helpers.cli.options import OutputOption, SortOption, UniqueOption
from libre_devops_helpers.cli.render import Output
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.microsoft.detections import action_types, checks, exclusions, testing


def register(app: typer.Typer) -> None:
    """Add ``check`` to ``app`` (the ``detections`` group)."""
    app.command("check")(check_rules)


def check_rules(
    paths: Annotated[
        list[Path] | None,
        typer.Argument(
            metavar="[PATH]...",
            help="Rule or hunt files, or folders of them, searched to any depth. Default: rules.",
            show_default=False,
        ),
    ] = None,
    action_type_files: Annotated[
        list[Path] | None,
        typer.Option(
            "--action-types",
            metavar="FILE",
            help="A list of each table's action types, as XDRInternals publishes them. Repeat "
            "it to add a file of your own.",
            show_default=False,
        ),
    ] = None,
    exclusion_paths: Annotated[
        list[Path] | None,
        typer.Option(
            "--exclusions",
            metavar="PATH",
            help="Exclusion files, or folders of them, checked against the rules. Repeatable.",
            show_default=False,
        ),
    ] = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Check custom detection rules offline: each continuous rule against the limits
    Defender runs a rule continuously within, the action types every rule compares, and
    the exclusions kept beside them.

    A continuous rule (frequency: PT0S, near real time) runs on each event as it arrives,
    so Defender runs one only when its query works on one event at a time. Microsoft lists
    the limits, and each is checked here: one table from its list, read first, as the
    Terraform module also requires (so no let before it); only the operators where,
    extend, project, parse, parse-kv, project-away and project-rename, and the functions
    Azure Monitor's transformations allow (so no summarize, join or union, and no
    has_any, has_all or in~, with what to write instead); no comments; a regular
    expression written in the query as a quoted string, not verbatim (@"..."); and not
    EmailEvents' LatestDeliveryLocation or LatestDeliveryAction.

    With --action-types, each ActionType value a query compares (==, =~, in, startswith
    and the like) is checked against Defender's list for the tables it reads, with the
    nearest listed value when it is not there: a rule comparing a value Defender never
    writes can never fire, and its tests pass regardless. Microsoft lists action types only
    in the portal's schema reference; XDRInternals publishes them as JSON at
    https://xdrinternals.com/ActionTypeSchema-latest.json, and a file of your own in the
    same shape adds any it lacks. A query that reads a table with no list (CloudAppEvents)
    is not checked for them. Hunt files can be checked too: only this applies to them.

    With --exclusions, each exclusion file is checked as it is written (kind, values,
    rules, reason and expires, and optionally ticket and columns), and each exclusion
    against the rules checked: one past its date is an error, since it is no longer
    applied, and one within 30 days of it a warning; so is naming a rule there is not, or
    one that maps nothing of the exclusion's kind. Check the whole rules folder, so that
    every rule an exclusion names is among those checked.

    Each problem is placed at its line and column in its file. A rule on a schedule may use
    all of KQL. Nothing signs in, and the Kusto emulator is not needed.

    Exits 3 on a problem, so a build step can gate on it, e.g. ldo xdr detections check
    rules.
    """
    rule_paths = testing.find_rules(paths or [Path("rules")])
    if not rule_paths:
        raise InputError("there are no rule files to check", hint="name rule files or a folder")
    listed = action_types.read(action_type_files) if action_type_files else None
    results = [checks.check_file(path, listed=listed) for path in rule_paths]
    found = [(result.path, note) for result in results for note in result.notes]
    running = sum(1 for result in results if result.continuous)
    counted = f"{len(results)} rule file(s), {running} continuous"
    if exclusion_paths:
        loaded = exclusions.read(testing.find_rules(exclusion_paths, what="exclusion files"))
        rules = [(result.path, result.spec) for result in results]
        found.extend(loaded.notes)
        found.extend(exclusions.check(loaded, rules, datetime.now(UTC).date()))
        counted += f", {len(loaded.exclusions)} exclusion(s) in {loaded.files} file(s)"
    errors, _warnings = documents.check_table(found, len(results), output, counted=counted)
    if errors:
        raise typer.Exit(ATTENTION)
