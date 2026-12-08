"""What the json and yaml commands share: reading a file or stdin, finding files under a
folder, writing documents as JSON or YAML, getting values out of them by path, and listing
what a check found.

Each command reads its own format (core.json_text, core.yaml_reader) into the same plain
values, so everything after the reading is here, and both behave alike.
"""

import json
import math
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import typer

from libre_devops_helpers.cli import render
from libre_devops_helpers.cli.render import Output
from libre_devops_helpers.core import brand, field_paths, json_schema, yaml_text
from libre_devops_helpers.core import colour as core_colour
from libre_devops_helpers.core.errors import InputError, NotFoundError
from libre_devops_helpers.core.json_text import Note
from libre_devops_helpers.microsoft.logicapps import wdl

_SEVERITY_COLOURS = {"error": "red", "warning": "yellow"}

# JSON has no infinity or NaN, so a YAML value holding one cannot be written as JSON.
NON_FINITE_HINT = f"YAML can hold it: {brand.command('yaml show')} writes it as YAML"

# Reading ------------------------------------------------------------------------------------


def read_text(source: Path, *, what: str, hint: str) -> str:
    """The text of a file (any byte order mark kept, for check), or of stdin for ``-``.
    ``what`` names the format, and ``hint`` says how to pipe some in, for a terminal."""
    if str(source) == "-":
        if sys.stdin.isatty():
            raise InputError(f"no {what} to read", hint=hint)
        return sys.stdin.read()
    try:
        return source.read_bytes().decode("utf-8")
    except FileNotFoundError:
        raise InputError(f"no such file: {source}") from None
    except (OSError, UnicodeDecodeError) as exc:
        raise InputError(f"cannot read {source}: {exc}") from None


def read_schema(source: str | None) -> json_schema.Schema | None:
    """The JSON Schema --schema names: a file, or ``wdl`` for Logic Apps' own schema of a
    workflow definition, corrected; None when there is none."""
    if source is None:
        return None
    if source == "wdl":
        return wdl.schema()
    path = Path(source)
    text = read_text(
        path, what="a JSON Schema", hint="name the schema's file, e.g. --schema rule.schema.json"
    )
    return json_schema.Schema.from_text(text, label(path))


def files_under(sources: Sequence[Path], suffixes: Sequence[str]) -> list[Path]:
    """Each source, with a folder standing for every file under it ending in one of
    ``suffixes`` (".json", or ".yaml" and ".yml"), in order."""
    found: list[Path] = []
    for source in sources:
        if not source.is_dir():
            found.append(source)
            continue
        inside = sorted(
            path for path in source.rglob("*") if path.is_file() and path.suffix in suffixes
        )
        if not inside:
            raise InputError(f"no {' or '.join(suffixes)} files under {source}")
        found.extend(inside)
    return found


def label(path: Path) -> str:
    """What to call ``path`` in a message or a table: its name, or stdin for ``-``."""
    return "stdin" if str(path) == "-" else str(path)


# Writing ------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Layout:
    """How documents are written: as YAML or JSON, indented or compact, keys sorted or as
    they came, in colour or plain (None: on a terminal)."""

    sort_keys: bool
    compact: bool
    indent: int
    yaml: bool
    colour: bool | None


def write(documents: list[Any], layout: Layout) -> None:
    """Write ``documents`` to stdout as ``layout`` says, YAML's separated by ``---``."""
    if layout.sort_keys:
        documents = [_sorted(document) for document in documents]
    painted = core_colour.wanted() if layout.colour is None else layout.colour
    if layout.yaml:
        _write_yaml(documents, layout.indent or 2, painted)
    else:
        _write_json(documents, None if layout.compact else layout.indent, painted)


def _write_yaml(documents: list[Any], indent: int, painted: bool) -> None:
    # YAML's colours are JSON's: keys, strings, numbers, booleans, null.
    paint = core_colour.paint if painted else None
    for number, document in enumerate(documents):
        if number:
            typer.echo(core_colour.style("---", dim=True) if painted else "---", color=painted)
        typer.echo(yaml_text.dumps(document, indent=indent, paint=paint), nl=False, color=painted)


def _write_json(documents: list[Any], indent: int | None, painted: bool) -> None:
    for document in documents:
        if painted:
            text = core_colour.json_text(document, indent=indent)
        else:
            text = json.dumps(
                document,
                indent=indent,
                ensure_ascii=False,
                separators=(",", ":") if indent is None else None,
            )
        typer.echo(text, color=painted)


def _sorted(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _sorted(value[key]) for key in sorted(value)}
    if isinstance(value, list):
        return [_sorted(item) for item in value]
    return value


def refuse_non_finite(value: Any, *, source: str, path: str = "", hint: str) -> None:
    """Refuse ``value`` for JSON if it holds an infinity or NaN, which YAML can and JSON
    cannot, naming where in ``source``; ``path`` is where ``value`` itself is."""
    found = _non_finite(value, "" if path == "." else path)
    if found is not None:
        at, number = found
        raise InputError(
            f"{source}: {value_text(number)} at {at or '.'}, and JSON has no infinity or NaN",
            hint=hint,
        )


def _non_finite(value: Any, path: str) -> tuple[str, float] | None:
    """The first infinity or NaN in ``value``, and its path, looked for without recursion,
    as a document can be nested deeper than Python recurses."""
    waiting: list[tuple[str, Any]] = [(path, value)]
    while waiting:
        at, current = waiting.pop()
        if isinstance(current, float) and not math.isfinite(current):
            return at, current
        if isinstance(current, dict):
            children = [(field_paths.key_path(at, key), item) for key, item in current.items()]
        elif isinstance(current, list):
            children = [(f"{at}[{index}]", item) for index, item in enumerate(current)]
        else:
            continue
        waiting.extend(reversed(children))
    return None


# Getting ------------------------------------------------------------------------------------


def matches(documents: list[Any], steps: tuple[field_paths.Step, ...]) -> list[field_paths.Match]:
    """What ``steps`` reach in each document. Nothing in one of several documents is
    passed over; nothing in any is an error."""
    found: list[field_paths.Match] = []
    missing: NotFoundError | None = None
    for document in documents:
        try:
            found.extend(field_paths.resolve(document, steps))
        except NotFoundError as exc:
            missing = missing or exc
    if not found and missing is not None:
        raise missing
    return found


def value_text(value: Any, *, indent: int | None = None) -> str:
    """A value as get gives it: text as it is, with no quotes or escapes; an infinity or
    NaN as YAML writes it (.inf, .nan), as JSON has neither; and anything else as JSON."""
    if isinstance(value, str):
        return value
    if isinstance(value, float) and not math.isfinite(value):
        return yaml_text.dumps(value).rstrip("\n")
    return json.dumps(value, ensure_ascii=False, indent=indent)


def print_values(found: list[field_paths.Match], source: Path) -> None:
    """Each value on its own, ready to pipe on: one alone indented, several a line each."""
    alone = len(found) == 1
    for match in found:
        if not isinstance(match.value, float):
            refuse_non_finite(
                match.value, source=label(source), path=match.path, hint=NON_FINITE_HINT
            )
        typer.echo(value_text(match.value, indent=2 if alone else None))


def get_table(
    files: list[Path],
    steps: tuple[field_paths.Step, ...],
    load: Callable[[Path], list[Any]],
    output: Output,
) -> None:
    """A table of each file, the path each value is at in it, and the value: what get
    gives for a folder, or with -o. ``load`` reads one file's documents."""
    rows: list[tuple[str, field_paths.Match]] = []
    without: list[str] = []
    for file in files:
        try:
            found = matches(load(file), steps)
        except NotFoundError:
            without.append(label(file))
            continue
        rows.extend((label(file), match) for match in found)
    where = field_paths.display(steps)
    if not rows:
        raise NotFoundError(f"nothing at {where} in {len(files)} file(s)")
    for name, match in rows:
        # A lone infinity has a cell of its own (.inf), but no place in JSON.
        if output is Output.JSON or not isinstance(match.value, float):
            refuse_non_finite(match.value, source=name, path=match.path, hint=NON_FINITE_HINT)
    render.emit(
        output,
        ["FILE", "PATH", "VALUE"],
        [[file, match.path, value_text(match.value)] for file, match in rows],
        [{"file": file, "path": match.path, "value": match.value} for file, match in rows],
    )
    if without:
        render.note(f"nothing at {where} in {len(without)} file(s): {', '.join(without)}")


# Checking -----------------------------------------------------------------------------------


def check_table(
    found: list[tuple[Path, Note]], files: int, output: Output, *, counted: str = ""
) -> tuple[int, int]:
    """Write what a check found in ``files`` files: each note as a row of FILE, LINE,
    COLUMN, SEVERITY, RULE and MESSAGE, and the count on stderr, which ``counted`` (such
    as "12 rule file(s), 3 continuous") words instead of the files. Gives the errors and
    the warnings."""
    render.emit(
        output,
        ["FILE", "LINE", "COLUMN", "SEVERITY", "RULE", "MESSAGE"],
        [
            [
                label(path),
                str(note.line),
                str(note.column),
                (note.severity, _SEVERITY_COLOURS.get(note.severity)),
                note.rule,
                note.message,
            ]
            for path, note in found
        ],
        [{"file": label(path), **_note_record(note)} for path, note in found],
    )
    errors = sum(1 for _path, note in found if note.severity == "error")
    warnings = len(found) - errors
    render.note(f"{counted or f'{files} file(s)'}: {errors} error(s), {warnings} warning(s)")
    return errors, warnings


def _note_record(note: Note) -> dict[str, Any]:
    return {
        "line": note.line,
        "column": note.column,
        "severity": note.severity,
        "rule": note.rule,
        "message": note.message,
    }
