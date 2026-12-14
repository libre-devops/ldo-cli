"""Where an indicator has been seen: one Advanced Hunting query over every table holding its kind.

Handed an address, a file's hash or a user, the first question is where it has been seen.
Answering it by hand means knowing which of Defender XDR's tables has a column for it, and
what each table calls that column (``RemoteIP``, ``IPAddress``, ``SenderIPv4``). This writes
the query from the tables' own columns instead:

- ``plan`` reads the indicators, picks the columns by their names, and writes the query;
- the caller runs it, through Graph's ``runHuntingQuery`` or Defender for Endpoint's API;
- ``read`` makes sightings of the reply, and says which tables and columns were searched.

Tenants differ: a table comes with a product a tenant may not have, and Microsoft adds and
renames columns. One name the service does not know fails a whole query, so this one is
written to survive that. Each table is its own part of a ``union isfuzzy=true``, which drops
a part whose table is missing; each column is read through ``column_ifexists``, which reads
as empty when it is missing; and each table also answers with the columns it really has
(``getschema``), so "not seen" can be told from "not searched".

The query is fixed text around values checked first: an address by ``ipaddress``, a hash by
its length and digits, a user principal name by a pattern, and the window as datetimes
written here. Table and column names come from the schema, and are checked as names.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from libre_devops_helpers.core import fields
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.core.sorting import sort_records
from libre_devops_helpers.core.tables import QueryResult
from libre_devops_helpers.core.timewindow import Window
from libre_devops_helpers.core.util import ascii_lower, closest

# The most indicators one query looks for: a longer list is run in parts.
MAX_INDICATORS = 1000
# The tables Defender for Endpoint's own hunting API has: the device ones.
DEVICE_PREFIX = "Device"

Tables = Mapping[str, Mapping[str, str]]


@dataclass(frozen=True)
class _Family:
    """One sort of value: the names of the columns holding one, and of those holding
    several as text (a device's addresses, say), each matched whole."""

    columns: re.Pattern[str]
    lists: re.Pattern[str] | None = None


FAMILIES: dict[str, _Family] = {
    "ip": _Family(re.compile(r"\w*(?:IP|IPv4|IPv6|I[Pp]Address)"), re.compile(r"\w*IPAddresses")),
    "sha256": _Family(re.compile(r"\w*SHA256")),
    "sha1": _Family(re.compile(r"\w*SHA1")),
    "md5": _Family(re.compile(r"\w*MD5")),
    "user": _Family(re.compile(r"\w*(?:Upn|UPN)")),
}
# What a person asks for, and the families it can be: a hash is told apart by its length.
KINDS: dict[str, tuple[str, ...]] = {
    "ip": ("ip",),
    "hash": ("sha256", "sha1", "md5"),
    "user": ("user",),
}
# Each kind as an error message names it.
_CALLED = {"ip": "an IP address", "hash": "a hash", "user": "a user"}

_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_IP_TEXT = re.compile(r"[0-9A-Fa-f:.]{2,45}")
_HEX = re.compile(r"[0-9A-Fa-f]+")
_HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256"}
# A user principal name, in the characters Entra ID allows before the @ (and + and #, which
# guests' names have). Letters with accents are left out: the query compares in lower case,
# and Kusto and Python do not lower every letter alike.
_UPN = re.compile(r"[A-Za-z0-9'._!#^~+-]{1,64}@[A-Za-z0-9.-]{1,255}")
# The columns every part of the query answers with, so a tenant with none of the tables
# still answers, with no rows.
_ANSWER = (
    "datatable(Indicator:string, Table:string, Column:string, Events:long, "
    "FirstSeen:datetime, LastSeen:datetime, Found:string)[]"
)
_SUMMARY = "summarize Events = count(), FirstSeen = min(At), LastSeen = max(At)"


@dataclass(frozen=True)
class Indicator:
    """One value to look for: as it was given, the family of column that holds it, and the
    spellings searched, in lower case (an IPv4 address also as IPv6 writes it)."""

    given: str
    family: str
    searched: tuple[str, ...]


@dataclass(frozen=True)
class Search:
    """One table to search: its column of time (None when it has none), the columns holding
    one value each, and the columns holding several as text."""

    table: str
    time: str | None
    columns: tuple[str, ...]
    lists: tuple[str, ...] = ()


@dataclass(frozen=True)
class Plan:
    """What to look for and where: the indicators, each table's columns, and the window.
    ``left_out`` names tables with a column for it that this plan may not search (those
    Defender for Endpoint's API lacks)."""

    kind: str
    indicators: tuple[Indicator, ...]
    searches: tuple[Search, ...]
    window: Window
    left_out: tuple[str, ...] = ()

    @property
    def query(self) -> str:
        """The KQL that finds the indicators, and says what each table has."""
        return pivot_query(self.indicators, self.searches, self.window)


@dataclass(frozen=True)
class Sighting:
    """One place an indicator was seen: the table and column, how many events, and when
    the first and the last of them were. ``kind`` is the indicator's family (a hash's is
    sha256, sha1 or md5)."""

    indicator: str
    kind: str
    table: str
    column: str
    events: int
    first_seen: datetime | None
    last_seen: datetime | None


@dataclass(frozen=True)
class Found:
    """What a pivot found, and what it really searched. ``searched`` has each table the
    tenant answered for, with the columns it has; ``missing_tables`` the tables it does not
    have; ``missing_columns`` the columns its tables lack, as ``Table.Column``; ``not_seen``
    the indicators found nowhere."""

    sightings: tuple[Sighting, ...]
    searched: tuple[Search, ...]
    missing_tables: tuple[str, ...]
    missing_columns: tuple[str, ...]
    not_seen: tuple[str, ...]


def read_indicators(kind: str, values: Iterable[str]) -> tuple[Indicator, ...]:
    """The indicators ``values`` name, each checked as ``kind`` (ip, hash or user), without
    repeats. InputError for one that is not, for none, and for more than one query takes."""
    reader = _READERS.get(kind)
    if reader is None:
        raise InputError(f"unknown kind of indicator: {kind}", hint=f"use {', '.join(KINDS)}")
    found: dict[str, Indicator] = {}
    for value in values:
        text = value.strip()
        if text:
            indicator = reader(text)
            found.setdefault(indicator.searched[0], indicator)
    if not found:
        raise InputError("no indicators given")
    if len(found) > MAX_INDICATORS:
        raise InputError(
            f"{len(found):,} indicators is more than one query looks for ({MAX_INDICATORS:,})",
            hint="split the list, and run it in parts",
        )
    return tuple(found.values())


def searches(families: Iterable[str], tables: Tables) -> tuple[Search, ...]:
    """Each of ``tables`` with a column for one of ``families``, in the tables' order, with
    those columns. A column holding one value must be text; one holding several is read as
    text whatever its type."""
    chosen = [FAMILIES[family] for family in families]
    found = []
    for table, columns in tables.items():
        single = [
            name
            for name, kind in columns.items()
            if kind == "string" and any(family.columns.fullmatch(name) for family in chosen)
        ]
        several = [
            name
            for name in columns
            if any(family.lists and family.lists.fullmatch(name) for family in chosen)
        ]
        if single or several:
            names = [table, *single, *several]
            _require_names(names)
            found.append(Search(table, time_column(columns), tuple(single), tuple(several)))
    return tuple(found)


def plan(
    kind: str,
    values: Iterable[str],
    tables: Tables,
    window: Window,
    *,
    only: Iterable[str] = (),
    device_tables_only: bool = False,
) -> Plan:
    """The search for ``values`` of ``kind`` in ``window``, over the ``tables`` with a column
    for it: just the tables ``only`` names when it names any, and just the device tables with
    ``device_tables_only`` (for Defender for Endpoint's API, which has no others)."""
    indicators = read_indicators(kind, values)
    families = list(dict.fromkeys(indicator.family for indicator in indicators))
    everywhere = searches(families, tables)
    wanted = _only(everywhere, list(only), kind, tables)
    left_out: tuple[str, ...] = ()
    if device_tables_only:
        left_out = tuple(s.table for s in wanted if not s.table.startswith(DEVICE_PREFIX))
        wanted = tuple(s for s in wanted if s.table.startswith(DEVICE_PREFIX))
    if not wanted:
        raise InputError(
            f"no table left to search for {_CALLED[kind]}",
            hint="the Defender for Endpoint API has the device tables only: leave out --endpoint",
        )
    return Plan(kind, indicators, wanted, window, left_out)


def pivot_query(indicators: Iterable[Indicator], wanted: Iterable[Search], window: Window) -> str:
    """The KQL looking for ``indicators`` in each of ``wanted`` inside ``window``. Each table
    answers twice: once with the columns it has (``Found``), once with a row for each
    indicator and column it was seen in."""
    chosen = list(indicators)
    spellings = [spelling for indicator in chosen for spelling in indicator.searched]
    places = list(wanted)
    lines = [f"let indicators = dynamic({json.dumps(spellings)});"]
    if any(search.lists for search in places):
        # Text holding several values is searched by word, which finds an address however
        # it is written, so each indicator's first spelling is enough there.
        lines.append(f"let terms = dynamic({json.dumps([i.searched[0] for i in chosen])});")
    parts = [f"({_ANSWER})"]
    for search in places:
        parts.append(_schema_part(search.table))
        if search.columns:
            parts.append(_columns_part(search, window))
        parts.extend(_list_part(search, column, window) for column in search.lists)
    lines.append("union isfuzzy=true")
    lines.append(",\n".join(f"    {part}" for part in parts))
    return "\n".join(lines)


def read(planned: Plan, result: QueryResult) -> Found:
    """``result`` (of ``planned.query``) as what was found and what was searched."""
    has: dict[str, set[str]] = {}
    for row in result.rows:
        columns = fields.text(row, "Found")
        if columns:
            has[fields.text(row, "Table")] = set(columns.split(","))
    searched, missing_tables, missing_columns = _searched(planned.searches, has)
    sightings = _sightings(planned.indicators, result)
    seen = {sighting.indicator for sighting in sightings}
    not_seen = tuple(i.given for i in planned.indicators if i.given not in seen)
    return Found(sightings, searched, missing_tables, missing_columns, not_seen)


def _ip(text: str) -> Indicator:
    """An address: IPv4 as itself and as IPv6 writes it (``::ffff:203.0.113.7``, which
    device events hold), IPv6 in its short form."""
    hint = "give one address, such as 203.0.113.7 or 2001:db8::1 (a range is not searched)"
    if not _IP_TEXT.fullmatch(text):
        raise InputError(f"not an IP address: {text}", hint=hint)
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        raise InputError(f"not an IP address: {text}", hint=hint) from None
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is None:
            return Indicator(text, "ip", (str(address).lower(),))
        address = address.ipv4_mapped
    return Indicator(text, "ip", (str(address), f"::ffff:{address}"))


def _hash(text: str) -> Indicator:
    """A file's hash: MD5, SHA-1 or SHA-256, by how long it is."""
    family = _HASH_LENGTHS.get(len(text)) if _HEX.fullmatch(text) else None
    if family is None:
        raise InputError(
            f"not an MD5, SHA-1 or SHA-256 hash: {text}",
            hint="a hash is 32, 40 or 64 hexadecimal characters",
        )
    return Indicator(text, family, (text.lower(),))


def _user(text: str) -> Indicator:
    """A user, by user principal name."""
    if not _UPN.fullmatch(text):
        raise InputError(
            f"not a user principal name: {text}",
            hint="give the sign-in name, such as alice@contoso.example: letters without "
            "accents, digits and ' . _ - ! # ^ ~ + before the @",
        )
    return Indicator(text, "user", (text.lower(),))


_READERS = {"ip": _ip, "hash": _hash, "user": _user}


def _require_names(names: Iterable[str]) -> None:
    """Table and column names go into the query as they are, so each must be a name."""
    for name in names:
        if not _NAME.fullmatch(name):
            raise ValueError(f"not a table or column name: {name!r}")


def time_column(columns: Mapping[str, str]) -> str | None:
    """The column a table's events are dated by: ``Timestamp``, else its first datetime."""
    if "Timestamp" in columns:
        return "Timestamp"
    for name, kind in columns.items():
        if kind == "datetime":
            return name
    return None


def _only(
    everywhere: tuple[Search, ...], named: list[str], kind: str, tables: Tables
) -> tuple[Search, ...]:
    """The searches for the tables ``named`` (whatever the case of A to Z), or all of them
    when none are. InputError for a name that is no table, or a table with no column of this
    kind."""
    if not named:
        return everywhere
    # Names are compared as the PowerShell twin compares them: str.casefold changes more
    # than A to Z, so a Kelvin sign would name a table that has a K.
    by_name = {ascii_lower(search.table): search for search in everywhere}
    known = {ascii_lower(table): table for table in tables}
    wanted: dict[str, Search] = {}
    for name in named:
        search = by_name.get(ascii_lower(name))
        if search is None:
            raise _no_such_table(name, kind, known, [s.table for s in everywhere])
        wanted[search.table] = search
    return tuple(wanted.values())


def _no_such_table(
    name: str, kind: str, known: Mapping[str, str], searchable: list[str]
) -> InputError:
    table = known.get(ascii_lower(name))
    if table is not None:
        return InputError(
            f"{table} has no column for {_CALLED[kind]}",
            hint=f"the tables that do: {', '.join(searchable)}",
        )
    guess = closest(name, searchable) or closest(name, known.values())
    hint = f"did you mean {guess}?" if guess else f"use one of {', '.join(searchable)}"
    return InputError(f"no table called {name}", hint=hint)


def _schema_part(table: str) -> str:
    """The columns ``table`` really has, as one row: how ``read`` knows it was searched."""
    return (
        f'({table} | getschema | summarize Found = strcat_array(make_list(ColumnName), ",")'
        f' | project Table = "{table}", Found)'
    )


def _read(column: str) -> str:
    return f'column_ifexists("{column}", "")'


def _dated(search: Search, window: Window, more: str = "") -> list[str]:
    """The lines giving each row its time as ``At``, and keeping the window's rows."""
    if search.time is None:
        return [f"| extend At = datetime(null){more}"]
    lines = [f'| extend At = column_ifexists("{search.time}", datetime(null)){more}']
    bounds = []
    if window.start is not None:
        bounds.append(f"At >= {_kql_time(window.start)}")
    if window.end is not None:
        bounds.append(f"At < {_kql_time(window.end)}")
    if bounds:
        lines.append(f"| where {' and '.join(bounds)}")
    return lines


def _columns_part(search: Search, window: Window) -> str:
    """One table's rows with an indicator in a column that holds one value: a row for each
    indicator and column. The table is read once, however many columns it has."""
    lines = [search.table, *_dated(search, window)]
    matches = [f"{_read(column)} in~ (indicators)" for column in search.columns]
    lines.append("| where " + "\n            or ".join(matches))
    if len(search.columns) == 1:
        column = search.columns[0]
        lines.append(
            f"| {_SUMMARY} by Indicator = tolower({_read(column)}), "
            f'Table = "{search.table}", Column = "{column}"'
        )
        return _part(lines)
    pairs = [f'pack_array("{column}", {_read(column)})' for column in search.columns]
    lines.append(
        "| mv-expand Hit = pack_array(\n            " + ",\n            ".join(pairs) + ")"
    )
    lines.append("| extend Column = tostring(Hit[0]), Indicator = tolower(tostring(Hit[1]))")
    lines.append("| where Indicator in (indicators)")
    lines.append(f'| {_SUMMARY} by Indicator, Table = "{search.table}", Column')
    return _part(lines)


def _list_part(search: Search, column: str, window: Window) -> str:
    """One table's rows with an indicator among the several values ``column`` holds as text:
    found by word, so 10.0.0.5 is not found in 10.0.0.50."""
    lines = [search.table, *_dated(search, window, f", Text = tostring({_read(column)})")]
    lines.append("| where Text has_any (terms)")
    lines.append("| mv-apply Indicator = terms to typeof(string) on (where Text has Indicator)")
    lines.append(f'| {_SUMMARY} by Indicator, Table = "{search.table}", Column = "{column}"')
    return _part(lines)


def _part(lines: list[str]) -> str:
    return "(" + "\n        ".join(lines) + ")"


def _kql_time(moment: datetime) -> str:
    return f"datetime({moment.astimezone(UTC):%Y-%m-%dT%H:%M:%SZ})"


def _searched(
    planned: Iterable[Search], has: Mapping[str, set[str]]
) -> tuple[tuple[Search, ...], tuple[str, ...], tuple[str, ...]]:
    """What the tenant let the plan search: each table it answered for with the columns it
    has, the tables it does not have, and the columns its tables lack."""
    searched: list[Search] = []
    missing_tables: list[str] = []
    missing_columns: list[str] = []
    for search in planned:
        there = has.get(search.table)
        if there is None:
            missing_tables.append(search.table)
            continue
        if search.time is not None and search.time not in there:
            # Without its time no row is inside the window, so nothing here was searched.
            missing_columns.append(f"{search.table}.{search.time}")
            continue
        columns = tuple(column for column in search.columns if column in there)
        lists = tuple(column for column in search.lists if column in there)
        missing_columns.extend(_lacking(search, there))
        if columns or lists:
            searched.append(Search(search.table, search.time, columns, lists))
    return tuple(searched), tuple(missing_tables), tuple(missing_columns)


def _lacking(search: Search, there: set[str]) -> list[str]:
    """The columns of ``search`` its table lacks, as ``Table.Column``. A column the table
    has under another spelling (``IpAddress`` for ``IPAddress``) is not lacking: the schema
    holds both, since Defender and a Sentinel workspace spell some differently."""
    spelt = {ascii_lower(column) for column in there}
    lacking = []
    for column in (*search.columns, *search.lists):
        if column not in there and ascii_lower(column) not in spelt:
            lacking.append(f"{search.table}.{column}")
    return lacking


def _sightings(indicators: Iterable[Indicator], result: QueryResult) -> tuple[Sighting, ...]:
    """The rows that are sightings, one for each indicator, table and column: the spellings
    of one indicator are added together. In the order the indicators were given, each
    indicator's newest first."""
    chosen = list(indicators)
    by_spelling = {spelling: indicator for indicator in chosen for spelling in indicator.searched}
    merged: dict[tuple[str, str, str], Sighting] = {}
    for row in result.rows:
        indicator = by_spelling.get(fields.text(row, "Indicator").lower())
        if indicator is None:
            # Not a sighting: a table's answer about its columns names no indicator.
            continue
        sighting = _sighting(indicator, row)
        key = (sighting.indicator, sighting.table, sighting.column)
        merged[key] = _together(merged[key], sighting) if key in merged else sighting
    order = {indicator.given: position for position, indicator in enumerate(chosen)}
    return tuple(
        sort_records(
            merged.values(),
            lambda sighting: order[sighting.indicator],
            (_last_seen, True),
            _table,
            _column,
        )
    )


def _sighting(indicator: Indicator, row: Mapping[str, Any]) -> Sighting:
    return Sighting(
        indicator=indicator.given,
        kind=indicator.family,
        table=fields.text(row, "Table"),
        column=fields.text(row, "Column"),
        events=int(fields.number(row.get("Events")) or 0),
        first_seen=fields.when(row, "FirstSeen"),
        last_seen=fields.when(row, "LastSeen"),
    )


def _together(first: Sighting, second: Sighting) -> Sighting:
    """Two spellings of one indicator in one column, as one sighting."""
    starts = [moment for moment in (first.first_seen, second.first_seen) if moment]
    ends = [moment for moment in (first.last_seen, second.last_seen) if moment]
    return Sighting(
        indicator=first.indicator,
        kind=first.kind,
        table=first.table,
        column=first.column,
        events=first.events + second.events,
        first_seen=min(starts) if starts else None,
        last_seen=max(ends) if ends else None,
    )


def _last_seen(sighting: Sighting) -> datetime | None:
    return sighting.last_seen


def _table(sighting: Sighting) -> str:
    return sighting.table


def _column(sighting: Sighting) -> str:
    return sighting.column
