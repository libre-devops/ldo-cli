"""Whether the ActionType values a query compares are ones Defender writes.

A rule that compares ActionType with a value Defender never writes can never fire, and its
tests pass all the same, since a test's rows are written by the hand that wrote the query: a
rule once looked for "SID History changed", where Defender writes "SID-History changed".
Microsoft lists each table's action types only in the Defender portal's schema reference.
XDRInternals (https://xdrinternals.com, MIT licensed) publishes that list as JSON, and a
repository can add to it with a file of the same shape::

    [{"TableName": "IdentityDirectoryEvents", "ActionTypes": ["Account Delegation changed"]}]

A query is checked only when every table it reads that has an ActionType column is on a
list: CloudAppEvents, whose action types are Office 365's audit operations, is on none, and
a value compared in a query that reads it could be its.

Public API::

    from libre_devops_helpers.microsoft.detections import action_types

    listed = action_types.read([Path("action-types.json")])
    action_types.problems(query, listed)  # each unknown value, placed in the query
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping, Sequence
from functools import cache
from pathlib import Path
from typing import Any

from libre_devops_helpers.core import util, yaml_reader
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.core.json_text import Note
from libre_devops_helpers.core.text_files import read_text
from libre_devops_helpers.microsoft.detections import tables
from libre_devops_helpers.microsoft.detections.continuous import Token, read_tokens

ActionTypes = Mapping[str, frozenset[str]]

COLUMN = "ActionType"
RULE = "action-type"
_SHAPE = '[{"TableName": "DeviceEvents", "ActionTypes": ["AntivirusDetection", ...]}]'

# How each comparison treats case: True where it is case sensitive.
_EQUALS = {"==": True, "!=": True, "=~": False, "!~": False}
_IN = {"in": True, "!in": True, "in~": False, "!in~": False}


def _starts(listed: str, value: str) -> bool:
    return listed.startswith(value)


def _ends(listed: str, value: str) -> bool:
    return listed.endswith(value)


def _holds(listed: str, value: str) -> bool:
    return value in listed


# The operators that match part of a value, each with the test a listed value must pass. has
# matches whole terms, and is taken as contains here: a looser test, so never a false alarm.
_PARTS: dict[str, Callable[[str, str], bool]] = {
    "startswith": _starts,
    "endswith": _ends,
    "contains": _holds,
    "has": _holds,
}


def read(paths: Sequence[Path]) -> dict[str, frozenset[str]]:
    """Each table's action types, from every file in ``paths`` together: JSON or YAML lists
    of TableName and ActionTypes, as XDRInternals publishes them."""
    found: dict[str, set[str]] = {}
    for path in paths:
        for table, values in parse(_document(path, read_text(path).text), str(path)).items():
            found.setdefault(table, set()).update(values)
    return {table: frozenset(values) for table, values in found.items()}


def parse(document: Any, source: str) -> dict[str, frozenset[str]]:
    """Each table's action types from ``document``, a list of TableName and ActionTypes,
    checked; ``source`` names where it came from, for the errors."""
    if isinstance(document, dict):
        document = _key(document, "tables")
    if not isinstance(document, list):
        raise InputError(f"{source} is not a list of tables' action types", hint=f"write {_SHAPE}")
    found: dict[str, set[str]] = {}
    for item in document:
        table, values = _entry(source, item)
        found.setdefault(table, set()).update(values)
    return {table: frozenset(values) for table, values in found.items()}


def _document(path: Path, text: str) -> Any:
    if path.suffix.lower() == ".json":
        try:
            return json.loads(text)
        except ValueError as exc:
            raise InputError(f"{path} is not JSON: {exc}") from None
    scanned = yaml_reader.scan(text)
    if scanned.error is not None:
        raise InputError(f"{path} is not YAML: {scanned.error}") from None
    return scanned.documents[0]


def _entry(source: str, item: Any) -> tuple[str, list[str]]:
    table = _key(item, "tablename") if isinstance(item, dict) else None
    values = _key(item, "actiontypes") if isinstance(item, dict) else None
    if not isinstance(table, str) or not isinstance(values, list):
        raise InputError(
            f"{source}: each entry needs a TableName and a list of ActionTypes",
            hint=f"write {_SHAPE}",
        )
    if not all(isinstance(value, str) for value in values):
        raise InputError(f"{source}: {table}'s ActionTypes are not all text")
    return table, values


def _key(mapping: dict[str, Any], name: str) -> Any:
    """``mapping``'s value for ``name`` in any case: XDRInternals writes TableName, and
    copies of its list tableName."""
    for key, value in mapping.items():
        if isinstance(key, str) and key.lower() == name:
            return value
    return None


def problems(query: str, listed: ActionTypes) -> list[Note]:
    """Each ActionType value ``query`` compares that no table it reads has, placed by its
    line and position in the query (both from 1), with the nearest listed value."""
    readable = _tables(query, listed)
    if not readable:
        return []
    values = sorted(set().union(*(listed[table] for table in readable)))
    named = " or ".join(readable)
    tokens, _comments = read_tokens(query)
    found: list[Note] = []
    for index, token in enumerate(tokens):
        if token.kind == "word" and token.text == COLUMN:
            for operator, value in _compared(tokens, index):
                message = _unknown(operator, _literal(value.text), values, named)
                if message:
                    found.append(_note(query, value.start, message))
    return found


def _tables(query: str, listed: ActionTypes) -> list[str]:
    """The tables ``query`` reads that have an ActionType column, when all of them are
    listed; none when any is not, since a value compared could be that table's."""
    read = tables.referenced(query, _with_column())
    return read if all(name in listed for name in read) else []


@cache
def _with_column() -> frozenset[str]:
    """The shipped tables that have an ActionType column."""
    return frozenset(
        name for name, columns in tables.defender_tables().items() if COLUMN in columns
    )


def _compared(tokens: list[Token], index: int) -> list[tuple[str, Token]]:
    """The comparison after the ActionType at ``index``: its operator and each string it
    compares, or nothing when it is not one this checks."""
    if index + 2 >= len(tokens):
        return []
    operator, following = tokens[index + 1].text, tokens[index + 2]
    if operator in _EQUALS or _part(operator) is not None:
        return [(operator, following)] if following.kind == "string" else []
    if operator in _IN and following.text == "(":
        return [(operator, token) for token in _listed(tokens, index + 3)]
    return []


def _listed(tokens: list[Token], start: int) -> list[Token]:
    """The strings of an in (...) list, from ``start`` to its ``)``; none when it holds
    anything else, such as a let's name or dynamic([...])."""
    strings: list[Token] = []
    for token in tokens[start:]:
        if token.text == ")":
            return strings
        if token.kind == "string":
            strings.append(token)
        elif token.text != ",":
            return []
    return []


def _part(operator: str) -> tuple[Callable[[str, str], bool], bool] | None:
    """The test a listed value must pass for ``operator`` (startswith, !has_cs ...), and
    whether it is case sensitive; None when it is not such an operator."""
    name = operator.removeprefix("!")
    sensitive = name.endswith("_cs")
    test = _PARTS.get(name.removesuffix("_cs"))
    return (test, sensitive) if test is not None else None


def _unknown(operator: str, value: str, values: list[str], named: str) -> str:
    """Why ``value`` is no action type of the tables ``named``, or nothing when it is. An
    empty value is no action type meant: ActionType != "" asks whether there is one."""
    if not value:
        return ""
    part = _part(operator)
    if part is not None:
        test, sensitive = part
        fold: Callable[[str], str] = (lambda text: text) if sensitive else str.lower
        if any(test(fold(listed), fold(value)) for listed in values):
            return ""
        return f'no action type of {named} {operator.removeprefix("!")} "{value}"'
    sensitive = _EQUALS.get(operator, _IN.get(operator, True))
    if value in values:
        return ""
    same = [listed for listed in values if listed.lower() == value.lower()]
    if same and not sensitive:
        return ""
    if same:
        return f'Defender writes "{same[0]}": write it so, or compare with =~'
    return f'"{value}" is not an action type of {named}, as Defender\'s schema lists them' + (
        _nearest(value, values)
    )


def _nearest(value: str, values: list[str]) -> str:
    close = util.closest(value, values)
    return f': did you mean "{close}"?' if close else ""


def _literal(text: str) -> str:
    """The value a Kusto string literal holds: verbatim (@"...") doubles its quotes, and
    the others escape with a backslash."""
    text = text[1:] if text[:1] in "hH" else text
    if text.startswith("@"):
        quote = text[1]
        return text[2:-1].replace(quote * 2, quote)
    if text.startswith(("```", "~~~")):
        return text[3:-3]
    return _unescaped(text[1:-1])


# What Kusto reads after a backslash (asked of the emulator): these, and a character by its
# code, \uXXXX or \xXX. It refuses a query with any other.
_ESCAPES = {
    **{"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"', "'": "'"},
    **{"a": "\a", "b": "\b", "f": "\f", "v": "\v", "0": "\0"},
}
_CODED = re.compile(r"u([0-9A-Fa-f]{4})|x([0-9A-Fa-f]{2})")


def _unescaped(body: str) -> str:
    out: list[str] = []
    index = 0
    while index < len(body):
        char = body[index]
        coded = _CODED.match(body, index + 1) if char == "\\" else None
        if coded is not None:
            out.append(chr(int(coded[1] or coded[2], 16)))
            index = coded.end()
        elif char == "\\" and index + 1 < len(body):
            out.append(_ESCAPES.get(body[index + 1], body[index + 1]))
            index += 2
        else:
            out.append(char)
            index += 1
    return "".join(out)


def _note(query: str, offset: int, message: str) -> Note:
    line = query.count("\n", 0, offset) + 1
    position = offset - (query.rfind("\n", 0, offset) + 1) + 1
    return Note(line, position, "error", RULE, message)
