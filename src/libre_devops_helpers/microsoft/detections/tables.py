"""Defender XDR's advanced hunting tables, and Microsoft Sentinel's: their columns and types,
for testing rules and queries offline.

The package ships the 66 that Microsoft's advanced hunting reference lists
(``defender-tables.json``), made by scripts/defender_tables.py from the columns and types on
each table's page (third_party/microsoft-learn), and Sentinel's own tables with the Entra ID,
Microsoft 365 and Azure logs it reads most, and Defender's tables as its connector writes them
into a workspace, as a Log Analytics workspace has them (``sentinel-tables.json``, made by
scripts/sentinel_tables.py from Microsoft's Azure Monitor Logs reference). The two are apart,
since a table both have has other columns in each (``AccountUPN`` in a workspace's
IdentityInfo, ``AccountUpn`` in Defender's; a workspace's Device tables list
``TimeGenerated`` and no ``Timestamp``). A repository can add tables of its own, or replace
one, with a file of the same shape::

    {"tables": {"MyTable": {"Timestamp": "datetime", "ReportId": "long", "Detail": "string"}}}

or with each table a list of its columns::

    {"MyTable": [{"name": "Timestamp", "type": "datetime"}, {"name": "Detail", "type": "string"}]}

Public API::

    from libre_devops_helpers.microsoft.detections import tables

    known = tables.defender_tables() | tables.read_tables(Path("tables.json"))
    sentinel = tables.sentinel_tables()
    tables.referenced(query, known)        # the known tables a query names
    tables.required_columns(query, known)  # the columns Defender needs in its result
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from functools import cache
from importlib import resources
from pathlib import Path
from typing import Any

from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.core.text_files import read_text

FILE = "defender-tables.json"
SENTINEL_FILE = "sentinel-tables.json"
# The scalar types a Kusto column can have.
TYPES = frozenset(
    {"bool", "datetime", "decimal", "dynamic", "guid", "int", "long", "real", "string", "timespan"}
)
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# What a query is made of, for finding the tables it names: strings and comments are skipped,
# so a table's name inside one is not taken for the table. Verbatim strings (@"...") double
# their quotes; the others escape with a backslash; ``` strings span lines.
_TOKENS = re.compile(
    r"```.*?```|@'[^']*(?:''[^']*)*'|@\"[^\"]*(?:\"\"[^\"]*)*\""
    r"|'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\"|//[^\n]*|(?P<name>[A-Za-z_][A-Za-z0-9_]*)",
    re.DOTALL,
)

Tables = dict[str, dict[str, str]]


_WRITTEN = (
    'write {"tables": {"MyTable": {"Timestamp": "datetime", ...}}}, or '
    '{"MyTable": [{"name": "Timestamp", "type": "datetime"}, ...]}'
)


@cache
def _shipped(name: str) -> str:
    return resources.files(__package__).joinpath(name).read_text("utf-8")


def defender_tables() -> Tables:
    """The Defender XDR tables the package ships: each table's columns, in order, with their
    Kusto types. A new copy each time, so a caller may change it."""
    return parse_tables(json.loads(_shipped(FILE)), FILE)


def sentinel_tables() -> Tables:
    """The Microsoft Sentinel tables the package ships, as a Log Analytics workspace has
    them: each table's columns, in order, with their Kusto types. A new copy each time, so
    a caller may change it."""
    return parse_tables(json.loads(_shipped(SENTINEL_FILE)), SENTINEL_FILE)


def read_tables(path: Path) -> Tables:
    """The tables a file of the shipped file's shape describes: an InputError saying what is
    wrong with it when it is not one."""
    text = read_text(path).text
    try:
        document = json.loads(text)
    except ValueError as exc:
        raise InputError(f"{path} is not JSON: {exc}") from None
    except RecursionError:
        raise InputError(f"{path} is nested too deep to read") from None
    return parse_tables(document, str(path))


def parse_tables(document: Any, source: str) -> Tables:
    """``{"tables": {name: {column: type}}}``, or ``{name: [{"name": column, "type": type}]}``,
    checked: names Kusto takes without quoting, and types Kusto has. ``source`` names where
    it came from, for the errors. In the second shape a key starting with $ (``$schema``,
    ``$comment``) is a note, not a table."""
    if isinstance(document, dict) and "tables" not in document:
        return _listed_tables(document, source)
    tables = document.get("tables") if isinstance(document, dict) else None
    if not isinstance(tables, dict):
        raise InputError(f"{source} has no tables", hint=_WRITTEN)
    found: Tables = {}
    for name, columns in tables.items():
        found[_name(name, "table", source)] = _columns(name, columns, source)
    return found


def _listed_tables(document: dict[str, Any], source: str) -> Tables:
    """Tables written each as a list of its columns, each a name and a type."""
    found: Tables = {}
    for name, columns in document.items():
        if name.startswith("$"):
            continue
        if not isinstance(columns, list):
            raise InputError(f"{source}: table {name} is not a list of columns", hint=_WRITTEN)
        found[_name(name, "table", source)] = _columns(name, _pairs(name, columns, source), source)
    if not found:
        raise InputError(f"{source} has no tables", hint=_WRITTEN)
    return found


def _pairs(table: str, columns: list[Any], source: str) -> dict[str, Any]:
    """A table's list of columns as a map from each one's name to its type."""
    found: dict[str, Any] = {}
    for number, column in enumerate(columns):
        name = column.get("name") if isinstance(column, dict) else None
        kind = column.get("type") if isinstance(column, dict) else None
        if not isinstance(name, str) or not isinstance(kind, str):
            raise InputError(
                f"{source}: column {number + 1} of table {table} is not a name and a type",
                hint='write each column as {"name": "Timestamp", "type": "datetime"}',
            )
        if name in found:
            raise InputError(f"{source}: table {table} lists the column {name} twice")
        found[name] = kind
    return found


def _columns(table: str, columns: Any, source: str) -> dict[str, str]:
    if not isinstance(columns, dict) or not columns:
        raise InputError(f"{source}: table {table} has no columns")
    found: dict[str, str] = {}
    for column, kind in columns.items():
        _name(column, "column", source)
        if not isinstance(kind, str) or kind not in TYPES:
            raise InputError(
                f"{source}: {table}.{column} has the type {kind!r}, which Kusto does not have",
                hint="use one of " + ", ".join(sorted(TYPES)),
            )
        found[column] = kind
    return found


def _name(name: str, what: str, source: str) -> str:
    if not _NAME.fullmatch(name):
        raise InputError(
            f"{source}: {name!r} is not a {what} name Kusto takes without quoting",
            hint="use letters, digits and _, starting with a letter or _",
        )
    return name


def referenced(query: str, known: Iterable[str]) -> list[str]:
    """The tables in ``known`` that ``query`` names, in the order it first names them."""
    names = set(known)
    found: list[str] = []
    for token in _TOKENS.finditer(query):
        name = token.group("name")
        if name in names and name not in found:
            found.append(name)
    return found


def required_columns(query: str, known: Iterable[str]) -> list[str]:
    """The columns a custom detection's result must have for Defender to raise its alert,
    by Microsoft's rule for the tables the query reads: Timestamp always; with DeviceId and
    ReportId for a Defender for Endpoint table (Device...), nothing more for an Alert table,
    and ReportId for any other. These are how Defender finds the event a rule fired on."""
    names = referenced(query, known)
    if any(name.startswith("Device") for name in names):
        return ["Timestamp", "DeviceId", "ReportId"]
    if names and all(name.startswith("Alert") for name in names):
        return ["Timestamp"]
    return ["Timestamp", "ReportId"]
