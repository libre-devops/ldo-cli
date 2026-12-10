"""Where in a rule's file a query error is.

Kusto places a syntax error by its line and position in the query, and names what it could
not resolve without placing it at all. A person fixing the rule needs the line and column in
the YAML file, and for a misspelt name, the name meant. A query written as a literal block
(``query: |``) keeps its lines as the file's, so its places map exactly; one written any other
way is placed at its start, with the place in the query said beside it.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

from libre_devops_helpers.core import util
from libre_devops_helpers.core.errors import ApiError
from libre_devops_helpers.core.http import kusto_place
from libre_devops_helpers.microsoft.detections.tables import referenced

_UNRESOLVED = re.compile(r"named '(?P<name>[^']+)'")


@dataclass(frozen=True)
class QuerySource:
    """Where a rule's query was written: ``line`` and ``column`` of its value in ``path``,
    and for a literal block, the line of its ``|`` and the block's indent, so that line N
    of the query is that line plus N."""

    path: Path
    line: int
    column: int
    block: tuple[int, int] | None = None

    def place(self, query: str, line: int, position: int) -> tuple[int, int] | None:
        """The file's line and column of ``position`` on ``line`` of ``query``, both
        counted from 1; None when the query is not a literal block, or has no such line."""
        if self.block is None or not 1 <= line <= len(query.split("\n")):
            return None
        header, indent = self.block
        return header + line, indent + position


def source_of(path: Path, text: str, line: int, column: int, query: str) -> QuerySource:
    """Where ``query`` is in ``text``, the file ``path`` holds, given where its value starts:
    with the block's place when the value is a literal block whose lines the file holds."""
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    header = lines[line - 1] if 1 <= line <= len(lines) else ""
    if header[column - 1 : column] != "|":
        return QuerySource(path, line, column)
    for number, written in enumerate(query.split("\n"), start=1):
        if written.strip():
            return QuerySource(path, line, column, _block(lines, line, number, written))
    return QuerySource(path, line, column)


def _block(lines: list[str], header: int, number: int, written: str) -> tuple[int, int] | None:
    """(``header``, the block's indent) when the file's line ``header + number`` is the
    query's line ``written`` indented; None when the file does not hold it so."""
    if header + number > len(lines):
        return None
    held = lines[header + number - 1]
    indent = len(held) - len(written)
    if indent > 0 and held.endswith(written) and not held[:indent].strip():
        return header, indent
    return None


def explain(
    source: QuerySource, query: str, error: ApiError, known: Mapping[str, Mapping[str, str]]
) -> str:
    """What the engine said of ``query``, as ``file:line:column: the query failed: ...``: at
    the place the engine names, or for a name it could not resolve, where the query first
    writes it, with the table or column of ``known`` most likely meant."""
    text = reason(error)
    meant = ""
    found = kusto_place(text)
    if found is not None:
        text, line, position = found
        where: tuple[int, int] | None = (line, position)
    else:
        unresolved = _UNRESOLVED.search(text)
        name = unresolved["name"] if unresolved else ""
        where = _first(query, name) if name else None
        guess = util.closest(name, _names(query, known)) if name else None
        meant = f"; did you mean {guess}?" if guess and guess != name else ""
    exact = source.place(query, *where) if where else None
    if where and exact is None:
        text += f" (line {where[0]}, position {where[1]} of the query)"
    line_at, column_at = exact or (source.line, source.column)
    return f"{source.path}:{line_at}:{column_at}: the query failed: {text}{meant}"


def explain_appended(source: QuerySource, appended: str, error: ApiError) -> str:
    """What the engine said of ``appended``, the line a rule's exclusions add to its query,
    when the query runs without it: placed at the query, since the line is in no file, and
    shown, since it is what must change (the query returns a column no longer, say)."""
    text = reason(error)
    found = kusto_place(text)
    if found is not None:
        text = found[0]
    return (
        f"{source.path}:{source.line}:{source.column}: the query runs, but not with the line "
        f"its exclusions append, {appended}: {text}"
    )


def reason(error: ApiError) -> str:
    """The engine's reason, without the name and status every one of them starts with."""
    text = str(error)
    marker = f"HTTP {error.status} "
    return text.split(marker, 1)[1] if marker in text else text


def _first(query: str, name: str) -> tuple[int, int] | None:
    """Where ``query`` first writes ``name`` as a whole word: its line and position, from 1."""
    found = re.search(rf"(?<![\w$]){re.escape(name)}(?![\w$])", query)
    if found is None:
        return None
    before = query[: found.start()]
    return before.count("\n") + 1, len(before) - (before.rfind("\n") + 1) + 1


def _names(query: str, known: Mapping[str, Mapping[str, str]]) -> Iterable[str]:
    """What a name in ``query`` could have meant: each table, and the columns of the tables
    it reads."""
    names = list(known)
    for table in referenced(query, known):
        names.extend(column for column in known[table] if column not in names)
    return names
