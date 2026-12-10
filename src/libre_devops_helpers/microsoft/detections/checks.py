"""What ``xdr detections check`` finds in one rule or hunt file, each problem placed at its
line and column in the file.

Two checks read a file's query: a continuous rule's (frequency PT0S) against the limits
Defender runs it within (``continuous``), and, given Defender's lists of action types, each
ActionType value any query compares (``action_types``). A hunt has no frequency, so only the
second applies to it.

Public API::

    from libre_devops_helpers.microsoft.detections import checks

    found = checks.check_file(Path("rules/endpoint/x.yaml"), listed=action_types.read(paths))
    found.continuous, found.notes
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from libre_devops_helpers.core import fields, yaml_reader
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.core.json_text import Note
from libre_devops_helpers.core.text_files import read_text
from libre_devops_helpers.microsoft.detections import action_types, continuous, query_errors


@dataclass
class RuleCheck:
    """What checking one file found: whether it runs continuously, and each problem, at its
    line and column in the file; and what the file holds, empty when it could not be read."""

    path: Path
    continuous: bool = False
    notes: list[Note] = field(default_factory=list)
    spec: Mapping[str, Any] = field(default_factory=dict)


def check_file(path: Path, *, listed: action_types.ActionTypes | None = None) -> RuleCheck:
    """Check the rule or hunt file ``path``: when it runs continuously, its query against the
    limits, and with ``listed``, the action types its query compares. A file that cannot be
    read as YAML is one problem."""
    try:
        text = read_text(path).text
    except InputError as exc:
        return RuleCheck(path, notes=[Note(1, 1, "error", "rule-file", str(exc))])
    scanned = yaml_reader.scan(text)
    if scanned.error is not None or scanned.places is None:
        return RuleCheck(path, notes=[yaml_note(scanned.error)])
    spec = fields.mapping(scanned.documents[0] if scanned.documents else None)
    running = continuous.is_continuous(spec.get("frequency"))
    if not running and listed is None:
        return RuleCheck(path, spec=spec)
    query = spec.get("query")
    if not isinstance(query, str) or not query.strip():
        if not running:
            return RuleCheck(path, spec=spec)
        line, column = scanned.places.at(0, ["frequency"], key=True)
        message = "the rule runs continuously, and has no query to check"
        note = Note(line, column, "error", "rule-query", message)
        return RuleCheck(path, True, [note], spec)
    notes = continuous.problems(query) if running else []
    if listed is not None:
        notes = sorted([*notes, *action_types.problems(query, listed)], key=_place)
    source = query_errors.source_of(path, text, *scanned.places.at(0, ["query"]), query)
    return RuleCheck(path, running, [placed(source, query, note) for note in notes], spec)


def _place(note: Note) -> tuple[int, int]:
    return note.line, note.column


def yaml_note(error: Exception | None) -> Note:
    """Why a file could not be read, where reading stopped, as ``yaml check`` says it."""
    if isinstance(error, yaml_reader.NotYamlError):
        hint = f" ({error.hint})" if error.hint else ""
        return Note(error.line, error.column, "error", "rule-file", error.detail + hint)
    return Note(1, 1, "error", "rule-file", str(error or "the input is empty"))


def placed(source: query_errors.QuerySource, query: str, note: Note) -> Note:
    """``note``, placed in the query, placed in the file instead: exactly for a literal
    block, and otherwise at the query's start, saying where in the query."""
    exact = source.place(query, note.line, note.column)
    if exact is not None:
        return Note(exact[0], exact[1], note.severity, note.rule, note.message)
    where = f" (line {note.line}, position {note.column} of the query)"
    return Note(source.line, source.column, note.severity, note.rule, note.message + where)
