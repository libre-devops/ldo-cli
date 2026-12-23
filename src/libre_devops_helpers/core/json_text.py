"""JSON as people and tools really write it: read strictly, repaired when asked, checked.

Strict reading takes JSON, and documents one after another on lines of their own (JSON
Lines, or pretty-printed documents written back to back, as jq reads them). Repairing also
takes what people paste and tools half-write: comments, trailing commas, single-quoted
strings, unquoted keys, Python's ``True``, ``False`` and ``None``, JavaScript's
``undefined``, ``NaN`` and ``Infinity`` (which JSON cannot hold, so they become null), and
documents run together on one line. Each repair is a ``Note`` saying what changed, and
where in the text as given.

``check`` reports all of that, and what valid JSON can still get wrong for the tools that
read it: a key given twice (readers keep one, most often the last, and say nothing), keys
that differ only in case (PowerShell's ``ConvertFrom-Json`` refuses them), and a byte order
mark (Python's ``json`` and Go's ``encoding/json`` refuse it). Given a schema
(``core.json_schema``), it checks each document of valid JSON against it too, placing each
problem at the key or value at fault.

``expand`` replaces each string that holds a JSON object or array with what it holds, as a
Logic App's definition or an ARM property often arrives.

Public API::

    from libre_devops_helpers.core import json_text

    parsed = json_text.parse(text, repair=True)
    for note in parsed.notes:
        print(note.line, note.column, note.message)
    findings = json_text.check(text)
    findings = json_text.check(text, json_schema.Schema.from_text(schema_text, "s.json"))
"""

from __future__ import annotations

import bisect
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from libre_devops_helpers.core.errors import InputError

if TYPE_CHECKING:  # json_schema reads its schema with this module, so it imports this one
    from libre_devops_helpers.core.json_schema import Schema

BOM = "\ufeff"

# What repairing fixes, by rule, as a person would list it.
REPAIRABLE = {
    "comment": "comments",
    "trailing-comma": "trailing commas",
    "single-quote": "single-quoted strings",
    "bare-key": "unquoted keys",
    "literal": "Python's True, False and None, and JavaScript's undefined",
    "non-finite": "NaN and Infinity",
    "run-together": "documents run together on one line",
}

# Bare words other languages write for JSON's own: repairing writes JSON's.
_LITERALS = {"True": "true", "False": "false", "None": "null", "undefined": "null"}
_NON_FINITE = frozenset({"NaN", "Infinity", "-Infinity"})
_VALUE_KINDS = frozenset({"string", "quoted", "number", "word"})
# Bare words that are a value, in JSON or once repaired. Any other is not a document.
_VALUE_WORDS = frozenset({"true", "false", "null", *_LITERALS, *_NON_FINITE})
_INSIGNIFICANT = frozenset({"space", "comment"})
# JSON's own whitespace, which is all that may separate documents.
_SPACE = re.compile(r"[ \t\r\n]*")
# A JSON escape: anything else after a backslash in a single-quoted string loses it.
_JSON_ESCAPES = frozenset('"\\/bfnrtu')

_TOKEN = re.compile(
    r"""
    (?P<space>\s+)
    |(?P<comment>//[^\n]*|/\*.*?\*/)
    |(?P<string>"(?:[^"\\\n]|\\.)*")
    |(?P<quoted>'(?:[^'\\\n]|\\.)*')
    |(?P<number>-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)
    |(?P<word>-?[A-Za-z_$][A-Za-z0-9_$]*)
    |(?P<punct>[{}\[\]:,])
    |(?P<other>.)
    """,
    re.VERBOSE | re.DOTALL,
)


@dataclass(frozen=True)
class Note:
    """Something found in, or done to, JSON text: where (line and column in the text as
    given, from 1), how much it matters, which rule, and what it means.

    ``severity`` is ``error`` (it is not JSON), ``warning`` (it is JSON, but a reader may
    lose or refuse part of it) or ``fixed`` (a repair made).
    """

    line: int
    column: int
    severity: str
    rule: str
    message: str


@dataclass(frozen=True)
class Parsed:
    """The documents read, in order, and the notes on them: repairs made, and warnings."""

    documents: list[Any]
    notes: list[Note] = field(default_factory=list)


class NotJsonError(InputError):
    """Text that is not JSON. ``repairable`` names the rules (``REPAIRABLE``) it breaks
    that repairing fixes, and ``complete`` says whether that is all that is wrong, so
    repairing would give JSON."""

    def __init__(
        self, message: str, *, repairable: tuple[str, ...] = (), complete: bool = False
    ) -> None:
        super().__init__(message)
        self.repairable = repairable
        self.complete = complete


def parse(text: str, *, repair: bool = False) -> Parsed:
    """Every document in ``text``, strictly, or with ``repair`` after fixing what it can.

    A byte order mark is dropped either way. Raises ``NotJsonError`` saying where the text
    stops being JSON, and an ``InputError`` when there is nothing to read.
    """
    text = text.removeprefix(BOM)
    if not text.strip():
        raise InputError("the input is empty")
    return _parse_repaired(text) if repair else _parse_strict(text)


def check(text: str, schema: Schema | None = None) -> list[Note]:
    """What is wrong with ``text`` as JSON, in order: errors where it is not JSON (most of
    which repairing fixes), warnings where it is, but a reader may lose or refuse part of
    it, and with a ``schema``, what each document of valid JSON breaks of it. Empty when
    there is nothing to say."""
    notes: list[Note] = []
    if text.startswith(BOM):
        notes.append(
            Note(
                1,
                1,
                "warning",
                "byte-order-mark",
                "a byte order mark: Python's json and Go's encoding/json refuse it",
            )
        )
    text = text.removeprefix(BOM)
    if not text.strip():
        return [*notes, Note(1, 1, "error", "not-json", "no JSON at all: the text is empty")]
    walk = _Walk(text)
    notes.extend(repair.problem() for repair in walk.repairs)
    notes.extend(_decode_problems(walk))
    notes.extend(walk.key_notes())
    if schema is not None and not any(note.severity == "error" for note in notes):
        notes.extend(_schema_notes(schema, text, walk))
    return sorted(notes, key=lambda note: (note.line, note.column))


def _schema_notes(schema: Schema, text: str, walk: _Walk) -> list[Note]:
    places = _Places(walk.tokens).found
    notes = []
    for number, document in enumerate(_parse_strict(text).documents):
        for problem in schema.check(document):
            key_at, value_at = places[(number, problem.path)]
            line, column = walk.lines.at(key_at if problem.key else value_at)
            notes.append(Note(line, column, problem.severity, problem.rule, problem.message))
    return notes


class Places:
    """Where each key and value of valid JSON text starts, to place what is said of one:
    ``at(path)`` is the line and column (from 1) of the value at ``path`` (keys and item
    numbers) in the text's first document, or with ``key`` of its key. A byte order mark
    is not counted, as ``check`` counts none."""

    def __init__(self, text: str) -> None:
        walk = _Walk(text.removeprefix(BOM))
        self._found = _Places(walk.tokens).found
        self._lines = walk.lines

    def at(
        self, path: tuple[str | int, ...], *, key: bool = False, document: int = 0
    ) -> tuple[int, int]:
        """The line and column of the value at ``path`` in document ``document``, or of
        its key; a list item's key is the item. Raises ``KeyError`` for a path the text
        does not have."""
        key_at, value_at = self._found[(document, tuple(path))]
        return self._lines.at(key_at if key else value_at)


def expand(value: Any) -> tuple[Any, int]:
    """``value`` with every string that holds a JSON object or array replaced by what it
    holds, however deep, and how many there were."""
    counter = [0]
    return _expand(value, counter), counter[0]


# Reading -----------------------------------------------------------------------------------


class _Constant(ValueError):
    """NaN or Infinity, which JSON cannot hold, met while reading strictly."""


def _refuse_constant(name: str) -> Any:
    raise _Constant(name)


class _Reader:
    """Reads documents one after another, and notices a key given twice."""

    def __init__(self) -> None:
        self.duplicates = False
        self._decoder = json.JSONDecoder(
            object_pairs_hook=self._object, parse_constant=_refuse_constant
        )

    def documents(self, text: str) -> Iterator[tuple[Any, int, int]]:
        """Each document in ``text``, with the offsets it starts and ends at."""
        position = _skip_space(text, 0)
        while position < len(text):
            try:
                value, end = self._decoder.raw_decode(text, position)
            except RecursionError:
                raise json.JSONDecodeError("Nested too deep to read", text, position) from None
            yield value, position, end
            position = _skip_space(text, end)

    def _object(self, pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                self.duplicates = True
            result[key] = value
        return result


def _skip_space(text: str, position: int) -> int:
    found = _SPACE.match(text, position)
    return found.end() if found else position


def _parse_strict(text: str) -> Parsed:
    reader = _Reader()
    documents: list[Any] = []
    previous_end: int | None = None
    try:
        for value, start, end in reader.documents(text):
            if previous_end is not None and "\n" not in text[previous_end:start]:
                raise _run_together(text, start)
            documents.append(value)
            previous_end = end
    except json.JSONDecodeError as exc:
        message = f"not JSON: {exc.msg} at line {exc.lineno}, column {exc.colno}"
        raise _not_json(message, _Walk(text)) from None
    except _Constant as exc:
        raise _non_finite(text, str(exc)) from None
    notes = _Walk(text).key_notes(duplicates_only=True) if reader.duplicates else []
    return Parsed(documents, notes)


def _parse_repaired(text: str) -> Parsed:
    walk = _Walk(text)
    reader = _Reader()
    try:
        documents = [value for value, _start, _end in reader.documents(walk.text())]
    except json.JSONDecodeError as exc:
        line, column = walk.original(exc.pos)
        message = f"not JSON, even repaired: {exc.msg} at line {line}, column {column}"
        raise NotJsonError(message) from None
    notes = [repair.fixed() for repair in walk.repairs]
    if reader.duplicates:
        notes.extend(walk.key_notes(duplicates_only=True))
    return Parsed(documents, notes)


def _decode_problems(walk: _Walk) -> list[Note]:
    """Where the text is still not JSON once repaired: what repairing cannot fix."""
    try:
        for _document in _Reader().documents(walk.text()):
            pass
    except json.JSONDecodeError as exc:
        line, column = walk.original(exc.pos)
        return [Note(line, column, "error", "not-json", f"not JSON: {exc.msg}")]
    return []


def _not_json(message: str, walk: _Walk) -> NotJsonError:
    """``message`` as an error that says what repairing would fix, and whether that is all."""
    repairable = walk.rules()
    complete = bool(repairable) and not _decode_problems(walk)
    return NotJsonError(message, repairable=repairable, complete=complete)


def _run_together(text: str, start: int) -> NotJsonError:
    line, column = _Lines(text).at(start)
    message = (
        f"not JSON: a second document starts at line {line}, column {column}, on the line "
        "the one before it ended"
    )
    return _not_json(message, _Walk(text))


def _non_finite(text: str, name: str) -> NotJsonError:
    walk = _Walk(text)
    found = next((repair for repair in walk.repairs if repair.rule == "non-finite"), None)
    where = f" at line {found.line}, column {found.column}" if found else ""
    return _not_json(f"not JSON: {name}{where}, which JSON cannot hold", walk)


# Repairing --------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Token:
    kind: str
    text: str
    offset: int


@dataclass(frozen=True)
class _Repair:
    """One thing repairing changes: where, by which rule, said as done and as a problem."""

    line: int
    column: int
    rule: str
    done: str
    wrong: str

    def fixed(self) -> Note:
        return Note(self.line, self.column, "fixed", self.rule, self.done)

    def problem(self) -> Note:
        return Note(self.line, self.column, "error", self.rule, self.wrong)


class _Lines:
    """Offsets in a text as lines and columns, counted from 1."""

    def __init__(self, text: str) -> None:
        self._starts = [0, *(found.end() for found in re.finditer("\n", text))]

    def at(self, offset: int) -> tuple[int, int]:
        line = bisect.bisect_right(self._starts, offset)
        return line, offset - self._starts[line - 1] + 1


class _Walk:
    """One pass over the text's tokens: the repaired text, piece by piece with where each
    came from, and each repair made."""

    def __init__(self, text: str) -> None:
        self.tokens = [
            _Token(found.lastgroup or "other", found.group(), found.start())
            for found in _TOKEN.finditer(text)
        ]
        self.lines = _Lines(text)
        self.repairs: list[_Repair] = []
        self._pieces: list[tuple[str, _Token]] = []
        self._depth: list[str] = []
        self._ended_line = 0  # where the last top-level document ended; 0 before any
        for index, token in enumerate(self.tokens):
            self._token(index, token)

    def text(self) -> str:
        """The text with every repair made."""
        return "".join(written for written, _token in self._pieces)

    def rules(self) -> tuple[str, ...]:
        """The rules the repairs follow, each once, in the order first met."""
        return tuple(dict.fromkeys(repair.rule for repair in self.repairs))

    def original(self, position: int) -> tuple[int, int]:
        """Where ``position`` in the repaired text was in the text as given."""
        starts: list[int] = []
        total = 0
        for written, _token in self._pieces:
            starts.append(total)
            total += len(written)
        if not starts:
            return 1, 1
        index = max(bisect.bisect_right(starts, position) - 1, 0)
        token = self._pieces[index][1]
        inside = min(position - starts[index], max(len(token.text) - 1, 0))
        return self.lines.at(token.offset + inside)

    def key_notes(self, *, duplicates_only: bool = False) -> list[Note]:
        """Keys given twice in one object, and with ``duplicates_only`` unset, keys that
        differ only in case."""
        notes: list[Note] = []
        objects: list[dict[str, tuple[str, str]] | None] = []
        for index, token in enumerate(self.tokens):
            if token.kind == "punct" and token.text in "{[":
                objects.append({} if token.text == "{" else None)
            elif token.kind == "punct" and token.text in "}]":
                if objects:
                    objects.pop()
            elif objects and objects[-1] is not None and self._is_key(index):
                notes.extend(self._seen(objects[-1], token))
        if duplicates_only:
            return [note for note in notes if note.rule == "duplicate-key"]
        return notes

    def _seen(self, keys: dict[str, tuple[str, str]], token: _Token) -> list[Note]:
        key = _key_text(token)
        folded = key.casefold()
        line, column = self.lines.at(token.offset)
        if folded not in keys:
            keys[folded] = (key, f"line {line}, column {column}")
            return []
        first, first_at = keys[folded]
        if first == key:
            message = (
                f'the key "{key}" again (first at {first_at}): a reader keeps one, '
                "most often the last, and says nothing"
            )
            return [Note(line, column, "warning", "duplicate-key", message)]
        message = (
            f'the key "{key}" differs from "{first}" (at {first_at}) only in case: '
            "PowerShell's ConvertFrom-Json refuses that"
        )
        return [Note(line, column, "warning", "case-only-key", message)]

    def _token(self, index: int, token: _Token) -> None:
        scalar = _is_scalar(token)
        if not self._depth and (scalar or (token.kind == "punct" and token.text in "{[")):
            self._starts_document(token)
        if token.kind == "comment":
            self._fix(token, "comment", "removed a comment", "a comment: JSON has none")
            self._write(" ", token)  # keeps the tokens either side of it apart
        elif token.kind == "quoted":
            self._quoted(token)
        elif token.kind == "word":
            self._word(index, token)
        elif token.kind == "punct":
            self._punct(index, token)
        else:
            self._write(token.text, token)
        if scalar and not self._depth:
            self._ended_line = self.lines.at(token.offset)[0]

    def _starts_document(self, token: _Token) -> None:
        if self._ended_line and self.lines.at(token.offset)[0] == self._ended_line:
            self._fix(
                token,
                "run-together",
                "split documents run together on one line",
                "a second document on the line the one before it ended",
            )
            self._write("\n", token)  # so the repaired text is one document to a line

    def _quoted(self, token: _Token) -> None:
        self._fix(
            token,
            "single-quote",
            "double-quoted a single-quoted string",
            "a single-quoted string: JSON strings take double quotes",
        )
        self._write(_double_quoted(token.text), token)

    def _word(self, index: int, token: _Token) -> None:
        word = token.text
        if self._depth and self._depth[-1] == "{" and self._is_key(index):
            self._fix(token, "bare-key", f"quoted the key {word}", f"the key {word} is unquoted")
            self._write(json.dumps(word), token)
        elif word in _LITERALS:
            json_word = _LITERALS[word]
            wrong = f"{word} is not JSON, which writes {json_word}"
            self._fix(token, "literal", f"{word} became {json_word}", wrong)
            self._write(json_word, token)
        elif word in _NON_FINITE:
            self._fix(token, "non-finite", f"{word} became null", f"{word}, which JSON cannot hold")
            self._write("null", token)
        else:
            self._write(word, token)

    def _punct(self, index: int, token: _Token) -> None:
        if token.text == "," and self._next(index) in ("}", "]"):
            self._fix(token, "trailing-comma", "removed a trailing comma", "a trailing comma")
            return
        self._write(token.text, token)
        if token.text in "{[":
            self._depth.append(token.text)
        elif token.text in "}]" and self._depth:
            self._depth.pop()
            if not self._depth:
                self._ended_line = self.lines.at(token.offset)[0]

    def _is_key(self, index: int) -> bool:
        return self.tokens[index].kind in _VALUE_KINDS and self._next(index) == ":"

    def _next(self, index: int) -> str:
        """The next token that is not space or a comment, as text; empty at the end."""
        for position in range(index + 1, len(self.tokens)):
            token = self.tokens[position]
            if token.kind not in _INSIGNIFICANT:
                return token.text
        return ""

    def _write(self, text: str, token: _Token) -> None:
        self._pieces.append((text, token))

    def _fix(self, token: _Token, rule: str, done: str, wrong: str) -> None:
        line, column = self.lines.at(token.offset)
        self.repairs.append(_Repair(line, column, rule, done, wrong))


# The keys and item numbers from the top of a document to a value.
_Path = tuple[str | int, ...]


@dataclass
class _Open:
    """An object or array being read: where it is, and what of it has been read."""

    path: _Path
    is_object: bool
    items: int = 0
    key: str | None = None
    key_at: int = 0


class _Places:
    """Where each key and value in valid JSON starts, by document and path, as offsets:
    ``found[(document, path)]`` is the key's and the value's (for a list item or a
    document, both its own). A key given twice is placed where it was given last, as the
    value read is the last."""

    def __init__(self, tokens: list[_Token]) -> None:
        self.found: dict[tuple[int, _Path], tuple[int, int]] = {}
        self._open: list[_Open] = []
        self._document = -1
        for token in tokens:
            if token.kind != "space" and token.text not in (":", ","):
                self._token(token)

    def _token(self, token: _Token) -> None:
        if token.text in ("}", "]"):
            self._open.pop()
            return
        inside = self._open[-1] if self._open else None
        if inside is not None and inside.is_object and inside.key is None:
            inside.key, inside.key_at = json.loads(token.text), token.offset
            return
        path, key_at = self._value_path(inside, token.offset)
        self.found[(self._document, path)] = (key_at, token.offset)
        if token.text in ("{", "["):
            self._open.append(_Open(path, token.text == "{"))

    def _value_path(self, inside: _Open | None, offset: int) -> tuple[_Path, int]:
        if inside is None:
            self._document += 1
            return (), offset
        if inside.key is not None:
            path, key_at = (*inside.path, inside.key), inside.key_at
            inside.key = None
            return path, key_at
        inside.items += 1
        return (*inside.path, inside.items - 1), offset


def _is_scalar(token: _Token) -> bool:
    """Whether ``token`` is a whole value: a string, a number, or a word that is one."""
    if token.kind == "word":
        return token.text in _VALUE_WORDS
    return token.kind in ("string", "quoted", "number")


def _double_quoted(text: str) -> str:
    """A single-quoted string as JSON writes it: ``\\'`` is a quote, a bare ``"`` is
    escaped, and an escape JSON has not got loses its backslash, as JavaScript reads it."""

    def swap(found: re.Match[str]) -> str:
        part = found.group()
        if part == '"':
            return '\\"'
        if part[1] == "'":
            return "'"
        return part if part[1] in _JSON_ESCAPES else part[1]

    return '"' + re.sub(r'\\.|"', swap, text[1:-1], flags=re.DOTALL) + '"'


def _key_text(token: _Token) -> str:
    """A key as a reader sees it once its quotes and escapes are gone."""
    written = _double_quoted(token.text) if token.kind == "quoted" else token.text
    if token.kind not in ("string", "quoted"):
        return written
    try:
        value = json.loads(written)
    except ValueError:
        return written[1:-1]
    return value if isinstance(value, str) else written


# Expanding --------------------------------------------------------------------------------


def _expand(value: Any, counter: list[int]) -> Any:
    if isinstance(value, dict):
        return {key: _expand(item, counter) for key, item in value.items()}
    if isinstance(value, list):
        return [_expand(item, counter) for item in value]
    if isinstance(value, str):
        return _expand_string(value, counter)
    return value


def _expand_string(text: str, counter: list[int]) -> Any:
    stripped = text.strip()
    if (stripped[:1], stripped[-1:]) not in (("{", "}"), ("[", "]")):
        return text
    try:
        held = json.loads(stripped, parse_constant=_refuse_constant)
    except ValueError:  # an ARM expression such as [concat(...)], or any other text
        return text
    counter[0] += 1
    return _expand(held, counter)
