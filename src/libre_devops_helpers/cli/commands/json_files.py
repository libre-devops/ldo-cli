"""The json commands: show JSON tidy or as YAML, get values out of it, check it, merge it.

For JSON from anywhere: az rest, curl, a file, a folder of them. Each reads one document, or
several one after another (JSON Lines, as OTLP logs and many APIs write them). --repair
takes what people paste and tools half-write, and says what it changed; --expand unpacks
JSON held in strings. The reading, repairing and checking are core.json_text's, merging is
core.json_merge's, and paths are core.field_paths', which the yaml commands share.
"""

import json
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any, NoReturn

import typer

from libre_devops_helpers.cli import render
from libre_devops_helpers.cli.exits import ATTENTION
from libre_devops_helpers.cli.options import OutputOption, SortOption, UniqueOption
from libre_devops_helpers.cli.render import Output
from libre_devops_helpers.core import brand, field_paths, json_merge, json_text, yaml_text
from libre_devops_helpers.core import colour as core_colour
from libre_devops_helpers.core.errors import InputError, NotFoundError

json_app = typer.Typer(
    rich_markup_mode="markdown",
    name="json",
    help="JSON from anywhere: show it tidy or as YAML, get values out of it, check it, merge it.",
    no_args_is_help=True,
)


def register(app: typer.Typer) -> None:
    """Add the ``json`` group to ``app``: ``show``, ``get``, ``check`` and ``merge``."""
    app.add_typer(json_app)


_SEVERITY_COLOURS = {"error": "red", "warning": "yellow"}
_CHANGE_COLOURS = {"added": "green", "changed": "yellow", "removed": "red"}

RepairOption = Annotated[
    bool,
    typer.Option(
        "--repair",
        help="Fix what people paste and tools half-write first: comments, trailing commas, "
        "single quotes, unquoted keys, Python's True, False and None, NaN and Infinity (as "
        "null), and documents run together on one line. Each fix is noted on stderr, with "
        "its line and column.",
    ),
]
ExpandOption = Annotated[
    bool,
    typer.Option(
        "--expand",
        help="Unpack strings that hold JSON (a Logic App's definition, often) into what they "
        "hold, however deep.",
    ),
]
SortKeysOption = Annotated[bool, typer.Option("--sort-keys", help="Sort object keys.")]
CompactOption = Annotated[
    bool, typer.Option("--compact", "-c", help="One line per document, no spaces.")
]
IndentOption = Annotated[int, typer.Option("--indent", min=0, max=8, help="Spaces per level.")]
YamlOption = Annotated[bool, typer.Option("--yaml", help="Write it as YAML instead.")]
ColourOption = Annotated[
    bool | None,
    typer.Option(
        "--colour/--no-colour",
        help="Colour it, e.g. for less -R. Default: on a terminal, unless NO_COLOR is set.",
        show_default=False,
    ),
]


@json_app.command("show")
def show(
    file: Annotated[
        Path | None,
        typer.Argument(
            metavar="[FILE]",
            help="A JSON or JSON Lines file. Omit, or pass -, to read stdin.",
            show_default=False,
        ),
    ] = None,
    repair: RepairOption = False,
    expand: ExpandOption = False,
    sort_keys: SortKeysOption = False,
    compact: CompactOption = False,
    indent: IndentOption = 2,
    yaml: YamlOption = False,
    colour: ColourOption = None,
) -> None:
    """Show JSON from stdin or a file tidy, in colour on a terminal, or as YAML.

    For JSON from anywhere, e.g. az rest --url ... | ldo json show. It reads one document,
    or several one after another, and shows them indented, with keys, strings, numbers and
    brackets coloured (brackets by how deeply they nest). Piped on, it stays plain.

    Pasted something that is nearly JSON? pbpaste | ldo json show --repair fixes it, and
    says what it changed.
    """
    _refuse_compact_yaml(yaml, compact)
    source = file or Path("-")
    documents = _load(source, _read(source), repair=repair, expand=expand)
    _write(documents, _Layout(sort_keys, compact, indent, yaml, colour))


@json_app.command("get")
def get(
    source: Annotated[
        Path,
        typer.Argument(
            metavar="SOURCE",
            help="A JSON file, a folder (every .json file under it), or - for stdin.",
            show_default=False,
        ),
    ],
    path: Annotated[
        str,
        typer.Argument(
            metavar="PATH",
            help="What to get: alert.severity, items[0], items[-1] (the last), items[].name "
            '(each item\'s), ["key.with.dots"], or . for all of it.',
            show_default=False,
        ),
    ],
    repair: RepairOption = False,
    expand: ExpandOption = False,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: Annotated[
        Output | None,
        typer.Option(
            "--output",
            "-o",
            help="A table (FILE, PATH, VALUE) in this shape, instead of the values alone. "
            "Always a table for a folder.",
            show_default=False,
        ),
    ] = None,
) -> None:
    """Get values out of JSON, ready to pipe on.

    From a file or stdin, each value comes out on its own: text as it is, with no quotes or
    escapes, and anything else as JSON. So ldo json get rule.json query | ldo xdr hunt runs
    the query a file holds. With --expand the path can reach inside JSON held in a string.

    From a folder, or with -o, a table of each file, the path each value is at, and the
    value, e.g. ldo json get exports/ properties.state.
    """
    steps = field_paths.parse(path)
    files = _json_files([source])
    if source.is_dir() or output is not None:
        _get_table(files, steps, repair, expand, output or Output.TABLE)
        return
    documents = _load(source, _read(source), repair=repair, expand=expand)
    _print_values(_matches(documents, steps))


@json_app.command("check")
def check_command(
    files: Annotated[
        list[Path],
        typer.Argument(
            help="JSON files, folders (every .json file under each), or - for stdin.",
            show_default=False,
        ),
    ],
    strict: Annotated[bool, typer.Option("--strict", help="Warnings fail the check too.")] = False,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Check JSON for what stops it being JSON, and what its readers lose or refuse.

    Errors: comments, trailing commas, single quotes, unquoted keys, Python's True, False
    and None, NaN and Infinity, documents run together on one line, and anything else that
    is not JSON. All but the last, show --repair fixes. Warnings: a key given twice (readers
    keep one, most often the last, and say nothing), keys that differ only in case
    (PowerShell's ConvertFrom-Json refuses them), and a byte order mark (Python's json and
    Go's encoding/json refuse it).

    Exits 3 on an error, or with --strict a warning, so a build step can gate on it.
    """
    paths = _json_files(files)
    found = [(path, note) for path in paths for note in json_text.check(_read(path))]
    render.emit(
        output,
        ["FILE", "LINE", "COLUMN", "SEVERITY", "RULE", "MESSAGE"],
        [
            [
                _label(path),
                str(note.line),
                str(note.column),
                (note.severity, _SEVERITY_COLOURS.get(note.severity)),
                note.rule,
                note.message,
            ]
            for path, note in found
        ],
        [{"file": _label(path), **_record(note)} for path, note in found],
    )
    errors = sum(1 for _path, note in found if note.severity == "error")
    warnings = len(found) - errors
    render.note(f"{len(paths)} file(s): {errors} error(s), {warnings} warning(s)")
    fixable = sum(1 for _path, note in found if note.rule in json_text.REPAIRABLE)
    if fixable:
        render.note(f"{brand.command('json show --repair')} fixes {fixable} of the errors")
    if errors or (strict and warnings):
        raise typer.Exit(ATTENTION)


@json_app.command("merge")
def merge_command(
    files: Annotated[
        list[Path],
        typer.Argument(
            metavar="FILE...",
            help="JSON files in the order they apply: the first is the base, and each after it "
            "is laid over what came before. - reads stdin. A file of several documents gives "
            "each in turn.",
            show_default=False,
        ),
    ],
    patch: Annotated[
        bool,
        typer.Option(
            "--patch",
            help="Merge as a merge patch (RFC 7396), the PATCH body of Azure's REST "
            "guidelines and kubectl patch --type merge: null deletes a key, and a list is "
            "always replaced.",
        ),
    ] = False,
    lists: Annotated[
        str,
        typer.Option(
            "--lists",
            metavar="MODE",
            help="What a list laid over a list does: replace it (the default), append its "
            "items, add the unique ones not already there, or by-key=FIELD to merge items "
            "whose FIELD matches (by-key=name) and add the rest. Not with --patch.",
        ),
    ] = "replace",
    strict: Annotated[
        bool,
        typer.Option(
            "--strict",
            help="Refuse, and exit 3, if a file adds a key nothing before it had, or deletes "
            "one that is not there: a misspelt key otherwise adds itself, and the change it "
            "meant never happens.",
        ),
    ] = False,
    changes: Annotated[
        bool,
        typer.Option(
            "--changes",
            help="List what each file added, changed and removed, instead of the result.",
        ),
    ] = False,
    repair: RepairOption = False,
    expand: ExpandOption = False,
    sort_keys: SortKeysOption = False,
    compact: CompactOption = False,
    indent: IndentOption = 2,
    yaml: YamlOption = False,
    colour: ColourOption = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: Annotated[
        Output | None,
        typer.Option(
            "--output",
            "-o",
            help="The changes in this shape, with --changes (a table by default).",
            show_default=False,
        ),
    ] = None,
) -> None:
    """Merge JSON files into one: a base, and each file after it laid over it.

    A deep merge by default: objects merge key by key, all the way down, and anything else
    the later file has wins, a list whole unless --lists says otherwise. With --patch it is
    a merge patch (RFC 7396), where null deletes a key. Keys keep the base's order, and new
    ones follow. ldo json merge rule.json prod.json --strict lays a tenant's settings over a
    shared rule, and refuses a key the rule has not got, such as a misspelt one.
    """
    list_mode = json_merge.Lists.parse(lists)
    _refuse_compact_yaml(yaml, compact)
    if output is not None and not changes:
        raise InputError(
            "-o shapes the changes, so it needs --changes",
            hint="the merged document is JSON, or YAML with --yaml",
        )
    documents, labels = _documents_to_merge(files, repair=repair, expand=expand)
    try:
        merged = json_merge.merge(documents, patch=patch, lists=list_mode, strict=strict)
    except json_merge.StrictMergeError as exc:
        _refuse_unknown(exc.unknown, labels)
    if changes:
        _show_changes(merged.changes, labels, output or Output.TABLE)
    else:
        _write([merged.document], _Layout(sort_keys, compact, indent, yaml, colour))


# Reading ------------------------------------------------------------------------------------


def _read(source: Path) -> str:
    """The text of a file (any byte order mark kept, for check), or of stdin for ``-``."""
    if str(source) == "-":
        if sys.stdin.isatty():
            raise InputError(
                "no JSON to read",
                hint=f"pipe some in, e.g. az rest --url ... | {brand.COMMAND} json show",
            )
        return sys.stdin.read()
    try:
        return source.read_bytes().decode("utf-8")
    except FileNotFoundError:
        raise InputError(f"no such file: {source}") from None
    except (OSError, UnicodeDecodeError) as exc:
        raise InputError(f"cannot read {source}: {exc}") from None


def _json_files(sources: Sequence[Path]) -> list[Path]:
    """Each source, with a folder standing for every .json file under it."""
    found: list[Path] = []
    for source in sources:
        if not source.is_dir():
            found.append(source)
            continue
        inside = sorted(path for path in source.rglob("*.json") if path.is_file())
        if not inside:
            raise InputError(f"no .json files under {source}")
        found.extend(inside)
    return found


def _load(source: Path, text: str, *, repair: bool, expand: bool) -> list[Any]:
    """The documents in ``text``, repaired and expanded as asked, each change noted."""
    try:
        parsed = json_text.parse(text, repair=repair)
    except json_text.NotJsonError as exc:
        prefix = "" if str(source) == "-" else f"{source}: "
        raise InputError(f"{prefix}{exc}", hint=_repair_hint(exc, source)) from None
    for note in parsed.notes:
        where = f"{_label(source)}:{note.line}:{note.column}"
        if note.severity == "fixed":
            render.note(f"{where}: {note.message}")
        else:
            render.warn(f"{where}: {note.message}")
    if not expand:
        return parsed.documents
    expanded, count = json_text.expand(parsed.documents)
    if count:
        render.note(f"{_label(source)}: expanded {count} string(s) holding JSON")
    return list(expanded)


def _repair_hint(error: json_text.NotJsonError, source: Path) -> str | None:
    if not error.repairable:
        return None
    kinds = ", ".join(json_text.REPAIRABLE[rule] for rule in error.repairable)
    if error.complete:
        return f"--repair fixes {kinds}, and notes each fix"
    check = brand.command(f"json check {source}")
    return f"--repair fixes {kinds}, but more than that is wrong: {check} lists it all"


def _label(path: Path) -> str:
    return "stdin" if str(path) == "-" else str(path)


def _refuse_compact_yaml(yaml: bool, compact: bool) -> None:
    if yaml and compact:
        raise InputError("--compact is for JSON; YAML has no one-line form here")


# Showing ------------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Layout:
    """How show and merge write documents: the options they share."""

    sort_keys: bool
    compact: bool
    indent: int
    yaml: bool
    colour: bool | None


def _write(documents: list[Any], layout: _Layout) -> None:
    if layout.sort_keys:
        documents = [_sorted(document) for document in documents]
    painted = core_colour.wanted() if layout.colour is None else layout.colour
    if layout.yaml:
        _show_yaml(documents, layout.indent or 2, painted)
    else:
        _show_json(documents, None if layout.compact else layout.indent, painted)


def _show_yaml(documents: list[Any], indent: int, painted: bool) -> None:
    # YAML's colours are JSON's: keys, strings, numbers, booleans, null.
    paint = core_colour.paint if painted else None
    for number, document in enumerate(documents):
        if number:
            typer.echo(core_colour.style("---", dim=True) if painted else "---", color=painted)
        typer.echo(yaml_text.dumps(document, indent=indent, paint=paint), nl=False, color=painted)


def _show_json(documents: list[Any], indent: int | None, painted: bool) -> None:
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


# Getting ------------------------------------------------------------------------------------


def _matches(documents: list[Any], steps: tuple[field_paths.Step, ...]) -> list[field_paths.Match]:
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


def _print_values(matches: list[field_paths.Match]) -> None:
    alone = len(matches) == 1
    for match in matches:
        if isinstance(match.value, str):
            typer.echo(match.value)
        else:
            typer.echo(json.dumps(match.value, ensure_ascii=False, indent=2 if alone else None))


def _get_table(
    files: list[Path],
    steps: tuple[field_paths.Step, ...],
    repair: bool,
    expand: bool,
    output: Output,
) -> None:
    rows: list[tuple[str, field_paths.Match]] = []
    without: list[str] = []
    for file in files:
        try:
            matches = _matches(_load(file, _read(file), repair=repair, expand=expand), steps)
        except NotFoundError:
            without.append(_label(file))
            continue
        rows.extend((_label(file), match) for match in matches)
    where = field_paths.display(steps)
    if not rows:
        raise NotFoundError(f"nothing at {where} in {len(files)} file(s)")
    render.emit(
        output,
        ["FILE", "PATH", "VALUE"],
        [[file, match.path, _cell(match.value)] for file, match in rows],
        [{"file": file, "path": match.path, "value": match.value} for file, match in rows],
    )
    if without:
        render.note(f"nothing at {where} in {len(without)} file(s): {', '.join(without)}")


def _cell(value: Any) -> str:
    return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)


# Merging ------------------------------------------------------------------------------------


def _documents_to_merge(
    files: list[Path], *, repair: bool, expand: bool
) -> tuple[list[Any], list[str]]:
    """Every document in ``files``, in order, and what to call each: its file, and which
    document of that file when it holds several."""
    _refuse_merge_sources(files)
    documents: list[Any] = []
    labels: list[str] = []
    for file in files:
        found = _load(file, _read(file), repair=repair, expand=expand)
        documents.extend(found)
        for number in range(1, len(found) + 1):
            labels.append(
                _label(file) if len(found) == 1 else f"{_label(file)} (document {number})"
            )
    return documents, labels


def _refuse_merge_sources(files: list[Path]) -> None:
    if sum(1 for file in files if str(file) == "-") > 1:
        raise InputError("stdin can be read only once", hint="give - once, and files for the rest")
    for file in files:
        if file.is_dir():
            raise InputError(
                f"{file} is a folder: merge takes files, in the order they apply",
                hint=f"name them, e.g. {brand.command('json merge base.json overlays/*.json')}",
            )


def _refuse_unknown(unknown: list[json_merge.Change], labels: list[str]) -> NoReturn:
    for change in unknown:
        if change.kind == "removed":
            render.error(
                f"{labels[change.document - 1]}: deletes {change.path}, which is not there"
            )
        else:
            render.error(
                f"{labels[change.document - 1]}: adds {change.path}, which nothing before had"
            )
    render.note("check each for spelling, or leave out --strict to let them in")
    raise typer.Exit(ATTENTION)


def _show_changes(changes: list[json_merge.Change], labels: list[str], output: Output) -> None:
    render.emit(
        output,
        ["PATH", "CHANGE", "FROM", "TO", "FILE"],
        [
            [
                change.path,
                (change.kind, _CHANGE_COLOURS[change.kind]),
                "" if change.kind == "added" else _cell(change.before),
                "" if change.kind == "removed" else _cell(change.after),
                labels[change.document - 1],
            ]
            for change in changes
        ],
        [
            {
                "path": change.path,
                "change": change.kind,
                "from": change.before,
                "to": change.after,
                "file": labels[change.document - 1],
            }
            for change in changes
        ],
    )
    counts = {kind: sum(1 for change in changes if change.kind == kind) for kind in _CHANGE_COLOURS}
    render.note(", ".join(f"{count} {kind}" for kind, count in counts.items()))


def _record(note: json_text.Note) -> dict[str, Any]:
    return {
        "line": note.line,
        "column": note.column,
        "severity": note.severity,
        "rule": note.rule,
        "message": note.message,
    }
