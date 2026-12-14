"""Pivoting on an indicator: where an address, a file's hash or a user has been seen."""

from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Annotated, Any

import typer

from libre_devops_helpers.cli import render
from libre_devops_helpers.cli.options import (
    ColumnOption,
    EndpointOption,
    FromFileOption,
    FromOption,
    OutputOption,
    ProfileOption,
    SheetOption,
    ShowQueryOption,
    SinceOption,
    SortOption,
    TodayOption,
    ToOption,
    UniqueOption,
    WhereOption,
    YesterdayOption,
    get_runtime,
    names,
    time_window,
)
from libre_devops_helpers.cli.render import Output
from libre_devops_helpers.core.errors import NotFoundError
from libre_devops_helpers.core.timewindow import Window, last
from libre_devops_helpers.core.util import split_names
from libre_devops_helpers.microsoft.detections import tables as schemas
from libre_devops_helpers.microsoft.xdr import pivot as pivots
from libre_devops_helpers.microsoft.xdr.timeline import outside_retention

# How far back a pivot looks unless told: every table is read once, and a week of them is
# kinder to the tenant's hunting quota than all Advanced Hunting keeps.
DEFAULT_WINDOW = timedelta(days=7)
# The most indicators a note lists by name.
LISTED = 10


class Kind(StrEnum):
    """What the indicators are (``pivots.KINDS``)."""

    IP = "ip"
    HASH = "hash"
    USER = "user"


def register(app: typer.Typer) -> None:
    """Add ``pivot`` to ``app``."""
    app.command("pivot")(pivot)


def pivot(
    ctx: typer.Context,
    kind: Annotated[
        Kind,
        typer.Argument(
            help="What the indicators are: ip, hash (MD5, SHA-1 or SHA-256, told apart by "
            "length) or user (a user principal name).",
            show_default=False,
        ),
    ],
    indicators: Annotated[
        list[str] | None,
        typer.Argument(
            help='The indicators: "a,b,c", several arguments, or - to read stdin.',
            show_default=False,
        ),
    ] = None,
    from_file: FromFileOption = None,
    column: ColumnOption = None,
    sheet: SheetOption = None,
    where: WhereOption = None,
    tables: Annotated[
        list[str] | None,
        typer.Option(
            "--table",
            help="Only these tables. Comma-separated or repeated. Default: every table with "
            "a column for the kind.",
            show_default=False,
        ),
    ] = None,
    today: TodayOption = False,
    yesterday: YesterdayOption = False,
    since: SinceOption = None,
    start: FromOption = None,
    end: ToOption = None,
    endpoint: EndpointOption = False,
    show_query: ShowQueryOption = False,
    profile: ProfileOption = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Where an indicator has been seen: each table and column, how often, first and last.

    One Advanced Hunting query over every Defender XDR table with a column for the kind:
    an address in RemoteIP, IPAddress, SenderIPv4 and the rest, a hash in SHA256 and
    InitiatingProcessSHA256, a user in AccountUpn. Give several indicators, or a file of
    them, to sweep a list. The default is the last 7 days; Advanced Hunting keeps 30.

    An IPv4 address is also looked for as IPv6 writes it (::ffff:203.0.113.7), which
    device events hold. Hashes and users match whatever their case. A table or column the
    tenant does not have is skipped and named, so "not seen" is never said of somewhere
    that was not searched. Through Graph like 'xdr hunt', or --endpoint for the device
    tables alone.
    """
    wanted = names(indicators, from_file, column, sheet, where, what="indicators")
    window = time_window(today, yesterday, since, start, end, lambda now: last(DEFAULT_WINDOW, now))
    planned = pivots.plan(
        kind.value,
        wanted,
        schemas.defender_tables(),
        window,
        only=split_names(tables or []),
        device_tables_only=endpoint,
    )
    if show_query:
        render.echo(planned.query)
        return
    runtime = get_runtime(ctx).microsoft
    selected = runtime.profile(profile)
    hunting = runtime.xdr(selected) if endpoint else runtime.graph(selected)
    found = pivots.read(planned, hunting.hunt(planned.query))
    if not found.searched:
        raise NotFoundError(
            "none of the tables to search are in this tenant: "
            + ", ".join(search.table for search in planned.searches),
            hint="name a table it has with --table, or check the profile is for the right tenant",
        )
    render.emit(
        output,
        ["INDICATOR", "TABLE", "COLUMN", "EVENTS", "FIRST SEEN", "LAST SEEN"],
        [_row(sighting) for sighting in found.sightings],
        [_record(sighting) for sighting in found.sightings],
    )
    render.note(_summary(planned, found, window, selected.name))
    for line in _notes(planned, found):
        render.note(line)
    for warning in _warnings(found, window):
        render.warn(warning)


def _row(sighting: pivots.Sighting) -> list[render.Cell]:
    return [
        sighting.indicator,
        sighting.table,
        sighting.column,
        str(sighting.events),
        render.moment(sighting.first_seen),
        render.moment(sighting.last_seen),
    ]


def _record(sighting: pivots.Sighting) -> dict[str, Any]:
    return {
        "indicator": sighting.indicator,
        "kind": sighting.kind,
        "table": sighting.table,
        "column": sighting.column,
        "events": sighting.events,
        "first_seen": sighting.first_seen.isoformat() if sighting.first_seen else None,
        "last_seen": sighting.last_seen.isoformat() if sighting.last_seen else None,
    }


def _summary(planned: pivots.Plan, found: pivots.Found, window: Window, profile: str) -> str:
    """What was looked for, where, and how much of it was found."""
    columns = sum(len(search.columns) + len(search.lists) for search in found.searched)
    seen = len(planned.indicators) - len(found.not_seen)
    return (
        f"{seen} of {len(planned.indicators)} indicator(s) seen, {window.label}: searched "
        f"{columns} column(s) in {len(found.searched)} table(s) (profile {profile})"
    )


def _notes(planned: pivots.Plan, found: pivots.Found) -> list[str]:
    """What a person reads beside the sightings: the indicators seen nowhere, and the
    tables that were not searched because they are not there to search."""
    notes = []
    if found.not_seen:
        notes.append(f"not seen: {_listed(found.not_seen)}")
    if planned.left_out:
        notes.append(
            f"{len(planned.left_out)} table(s) left out, since the Defender for Endpoint API "
            f"has the device tables only: {', '.join(planned.left_out)}"
        )
    if found.missing_tables:
        notes.append("not in this tenant, so not searched: " + ", ".join(found.missing_tables))
    return notes


def _warnings(found: pivots.Found, window: Window) -> list[str]:
    """What may have hidden a sighting: columns the tenant's tables lack, and time outside
    what Advanced Hunting keeps."""
    warnings = []
    if found.missing_columns:
        warnings.append(
            "not in this tenant's tables, so not searched: " + ", ".join(found.missing_columns)
        )
    if outside_retention(window, datetime.now(UTC)):
        warnings.append("Advanced Hunting keeps 30 days of events, so nothing older is here")
    return warnings


def _listed(values: tuple[str, ...]) -> str:
    """The first few of ``values``, and how many more there are."""
    shown = ", ".join(values[:LISTED])
    more = len(values) - LISTED
    return f"{shown} and {more} more" if more > 0 else shown
