"""YAML read with the standard library alone, as YAML 1.2 reads it.

It reads what people write for configuration and pipelines:
- maps and lists, indented (block style) or bracketed (``[a, b]``, ``{a: 1}``)
- plain, single-quoted and double-quoted strings, over one line or several
- ``|`` and ``>`` blocks, with their chomping (``-``, ``+``) and indentation indicators
- comments
- several documents in one stream (``---``, ``...``)
- anchors and aliases (``&base``, ``*base``)
- ``<<`` merge keys, which YAML 1.2 dropped but GitLab CI, Compose and most readers keep

What it gives is what JSON holds, so the json tools work on it: maps with text keys,
lists, strings, whole numbers, floats, booleans and null.

Values are typed by YAML 1.2's core schema, as yq reads them. ``true``,
``false``, ``null`` and ``~`` are what they say, in lower, title or upper case. Whole numbers
are written ``12``, ``0o14`` or ``0xC``, and floats ``1.5``, ``1e3``, ``.inf`` or ``.nan``.
Everything else is a string. So ``yes``, ``on``, ``12:30`` and ``2026-09-24`` stay
strings, where YAML 1.1 (PyYAML, Ansible) makes a boolean, a number and a date of them, and
``010`` is ten, where 1.1 makes it eight. Terraform's ``yamldecode`` agrees with neither:
it reads ``yes`` and ``on`` as YAML 1.1 does, and rewrites dates (``core.yaml_check``).

A key is its text as written, so ``1: a`` and ``0x10: b`` have the keys ``"1"`` and
``"0x10"``. A key given twice is warned of, and the last value is kept.

What is refused, with its line and column:
- a tag other than the core schema's (``!Ref``, ``!reference``, ``!!timestamp``), since it
  means something only to the tool it was written for
- a key that is not text (``? key``, ``[a, b]: c``), or has an anchor or tag
- a tab in indentation, and control characters
- aliases that stand for more than ``ALIAS_LIMIT`` values (a YAML bomb)
- maps and lists nested more than ``DEPTH_LIMIT`` deep

Public API::

    from libre_devops_helpers.core import yaml_reader

    parsed = yaml_reader.parse(text)
    for note in parsed.notes:
        print(note.line, note.column, note.message)

    found = yaml_reader.scan(text)  # for checking: never raises, and keeps plain values

The cases it must meet, with LibreDevOpsHelpers' reader, are ``tests/fakes/shared/yaml-read.json``.
"""

from __future__ import annotations

import bisect
import math
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from typing import Any

from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.core.json_text import Note, Parsed

BOM = "\ufeff"
# How many values aliases may stand for in one stream, each counted whole. Past this a
# file is a YAML bomb (a billion laughs), or far bigger than it looks.
ALIAS_LIMIT = 1_000_000
# How deep maps and lists may nest, an alias's own nesting included.
DEPTH_LIMIT = 100
# The most digits Python reads or writes in a decimal number (its default int_max_str_digits):
# a whole number past it, in any base, could not be written out as JSON or YAML.
_MAX_DIGITS = 4300
_TOO_BIG = 10**_MAX_DIGITS

# The core schema's tags. ! alone means "not typed": a scalar stays a string.
_TAGS = frozenset({"!", "!!str", "!!int", "!!float", "!!bool", "!!null", "!!map", "!!seq"})
_CORE_PREFIX = "tag:yaml.org,2002:"
_TAG_HINT = (
    "a custom tag, such as CloudFormation's !Ref or GitLab's !reference, means something "
    "only to the tool it was written for, so it is not read"
)
# What a tag on a scalar asks for: the kinds of text that can be one, and what it is.
_TAG_KINDS = {
    "!!int": (("int",), "a whole number"),
    "!!float": (("int", "float"), "a number"),
    "!!bool": (("bool",), "true or false"),
    "!!null": (("null",), "null"),
}

_NULLS = frozenset({"null", "Null", "NULL", "~", ""})
_BOOLS = {"true": True, "True": True, "TRUE": True, "false": False, "False": False, "FALSE": False}
_DECIMAL = re.compile(r"[-+]?[0-9]+")
_OCTAL = re.compile(r"0o[0-7]+")
_HEX = re.compile(r"0x[0-9a-fA-F]+")
_FLOAT = re.compile(r"[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?")
_INFINITY = re.compile(r"[-+]?\.(?:inf|Inf|INF)")
_NAN = re.compile(r"\.(?:nan|NaN|NAN)")

# What YAML allows nowhere in a file: control characters but tab and line breaks (NEL,
# U+0085, is allowed), DEL, lone surrogates, and the non-characters U+FFFE and U+FFFF.
_UNPRINTABLE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x84\x86-\x9f\ud800-\udfff\ufffe\uffff]"
)
_SPACES = re.compile(r"[ \t]*")
_NAME = re.compile(r"[^ \t\n,\[\]{}]+")
_TAG = re.compile(r"![^ \t\n,\[\]{}]*")
_DIRECTIVE = re.compile(r"%YAML[ \t]+(1\.[0-9]+)[ \t]*(?:#.*)?")
_DIRECTIVE_NAME = re.compile(r"%[^ \t\n]*")
# Plain text on one line: up to a ': ' (or a ':' ending the line), a ' #', or the line's
# end; inside [ ] or { }, also up to , [ ] { } and a ':' before one of them.
_PLAIN_BLOCK = re.compile(r"(?:[^\n:#]|:(?=[^ \t\n])|(?<=[^ \t])#)*")
_PLAIN_FLOW = re.compile(r"(?:[^\n:#,\[\]{}]|:(?=[^ \t\n,\[\]{}])|(?<=[^ \t])#)*")
# What plain text may start with: anything but an indicator, or - ? : before more text.
_PLAIN_START_BLOCK = re.compile(r"[^ \t\n\-?:,\[\]{}#&*!|>'\"%@`]|[-?:](?=[^ \t\n])")
_PLAIN_START_FLOW = re.compile(r"[^ \t\n\-?:,\[\]{}#&*!|>'\"%@`]|[-?:](?=[^ \t\n,\[\]{}])")
_DOUBLE_RUN = re.compile(r'[^"\\\n]*')
_SINGLE_RUN = re.compile(r"[^'\n]*")
_HEX_DIGITS = re.compile(r"[0-9a-fA-F]+")
_SURROGATE = re.compile(r"[\ud800-\udfff]")

# What may follow an indicator (- : --- ...): a space, a tab, a line break or the end.
_AFTER_INDICATOR = ("", " ", "\t", "\n")
_FLOW_INDICATORS = frozenset(",[]{}")
_DIGITS = frozenset("123456789")
_ESCAPES = {
    "0": "\0",
    "a": "\a",
    "b": "\b",
    "t": "\t",
    "\t": "\t",
    "n": "\n",
    "v": "\v",
    "f": "\f",
    "r": "\r",
    "e": "\x1b",
    " ": " ",
    '"': '"',
    "/": "/",
    "\\": "\\",
    "N": "\x85",
    "_": "\xa0",
    "L": "\u2028",
    "P": "\u2029",
}
_HEX_ESCAPES = {"x": 2, "u": 4, "U": 8}
# A ? with nothing after it: YAML reads that as a null key, which JSON cannot have.
_NO_KEY = ("complex-key", "an explicit key (?) with no key")
# What cannot start a value, and why.
_CANNOT_START = {
    "]": ("a ] with no [ before it", ""),
    "}": ("a } with no { before it", ""),
    ",": ("a , with no value before it", ""),
    "|": ("a | block inside [ ] or { }", ""),
    ">": ("a > block inside [ ] or { }", ""),
    "-": ("a - with nothing after it", ""),
    ":": ("a : with no key before it", ""),
    "@": ("a value starting with @", "YAML keeps @ for later, so quote it"),
    "`": ("a value starting with `", "YAML keeps ` for later, so quote it"),
    "%": ("a value starting with %", "quote it"),
}
# Where a key should be, what was there instead.
_NOT_KEYS = {
    "?": "an explicit key (?) that is not text",
    "[": "a list or map as a key",
    "{": "a list or map as a key",
    "*": "an alias as a key",
    "&": "an anchor or tag on a key",
    "!": "an anchor or tag on a key",
}
_KEY_WHY = "a key here is plain or quoted text on one line, as JSON's keys are text"


class NotYamlError(InputError):
    """YAML that cannot be read: where (line and column, from 1), and by which rule.

    ``rule`` is ``not-yaml`` for text that is not YAML, or names what was refused:
    ``tab-indent``, ``unclosed-quote``, ``control-character``, ``directive``, ``tag``,
    ``tag-value``, ``complex-key``, ``unknown-alias``, ``recursive-alias``,
    ``alias-limit``, ``too-deep``, ``merge`` or ``number``. ``detail`` is the message
    without its line and column: what was found, and why.
    """

    def __init__(
        self,
        message: str,
        *,
        line: int,
        column: int,
        rule: str,
        hint: str | None = None,
        detail: str = "",
    ) -> None:
        super().__init__(message, hint=hint)
        self.line = line
        self.column = column
        self.rule = rule
        self.detail = detail or message


@dataclass(frozen=True)
class Plain:
    """A plain (unquoted) key or value with no tag, as written, and where it starts: what
    readers other than this one may type differently."""

    text: str
    line: int
    column: int
    key: bool


# Where a map's key was written, and its value (None when it has none), as offsets.
_Written = tuple[int, int | None]


class Places:
    """Where each key and value in a scanned stream was written, as a line and column: for
    a value inside an alias, where the anchor's node wrote it, and for a key a ``<<`` merged
    in, where the map it came from wrote it."""

    def __init__(
        self,
        documents: list[Any],
        roots: list[int],
        maps: dict[int, dict[str, _Written]],
        lists: dict[int, list[int]],
        place: Callable[[int], tuple[int, int]],
    ) -> None:
        self._documents = documents
        self._roots = roots
        self._maps = maps
        self._lists = lists
        self._place = place

    def at(self, document: int, path: Sequence[str | int], *, key: bool = False) -> tuple[int, int]:
        """Where the value ``path`` names in a document starts, or with ``key`` where its key
        is (an item's place for a list). A value left empty is placed at its key."""
        found = self._roots[document]
        container = self._documents[document]
        for number, step in enumerate(path):
            last = number == len(path) - 1
            found = self._offset(container, step, key=key and last, near=found)
            if not last:
                container = container[step]
        return self._place(found)

    def _offset(self, container: Any, step: str | int, *, key: bool, near: int) -> int:
        if isinstance(container, dict):
            written = self._maps.get(id(container), {}).get(str(step))
            if written is None:
                return near
            key_at, value_at = written
            return key_at if key or value_at is None else value_at
        starts = self._lists.get(id(container), [])
        return starts[step] if isinstance(step, int) and step < len(starts) else near


@dataclass(frozen=True)
class Scan:
    """What reading a stream found, up to its first error: the warnings, every plain key
    and value with no tag, in order, and the error, if there was one; and with no error,
    the documents and where each of their keys and values was written."""

    notes: list[Note] = field(default_factory=list)
    plains: list[Plain] = field(default_factory=list)
    error: InputError | None = None
    documents: list[Any] = field(default_factory=list)
    places: Places | None = None


def parse(text: str) -> Parsed:
    """Every document in ``text``, read as YAML 1.2, and warnings on them: a key given
    twice, and a ``%YAML`` directive for a version other than 1.2.

    A byte order mark is dropped, and a line may end CR LF or CR. Raises ``NotYamlError``
    saying where the text cannot be read, and an ``InputError`` when it holds no document.
    """
    text = _normalised(text)
    reader = _Reader(text)
    documents = reader.read()
    if not documents:
        raise _no_document()
    return Parsed(documents, reader.notes)


def scan(text: str) -> Scan:
    """Read ``text`` as ``parse`` does, for checking it: never raising for what is wrong
    with it, but giving the error (a ``NotYamlError``, or an ``InputError`` for no
    document) with all found before it, and keeping every plain key and value."""
    plains: dict[int, tuple[str, bool]] = {}
    try:
        reader = _Reader(_normalised(text), plains=plains)
    except InputError as exc:  # empty, or a control character, found before reading
        return Scan(error=exc)
    error: InputError | None = None
    documents: list[Any] = []
    try:
        documents = reader.read()
        if not documents:
            error = _no_document()
    except NotYamlError as exc:
        error = exc
    found = [Plain(text, *reader.place(at), key) for at, (text, key) in sorted(plains.items())]
    if error is not None:
        return Scan(reader.notes, found, error)
    return Scan(reader.notes, found, None, documents, reader.places(documents))


def _normalised(text: str) -> str:
    """``text`` with no byte order mark, and every line ending a line feed."""
    return text.removeprefix(BOM).replace("\r\n", "\n").replace("\r", "\n")


def _no_document() -> InputError:
    return InputError("the input holds no document, only comments")


def core_value(text: str) -> Any:
    """What YAML 1.2's core schema makes of ``text`` written plain: null, a boolean, a
    whole number, a float, or (anything else) the text itself."""
    return _core(text)[1]


# Typing ------------------------------------------------------------------------------------


class _TooLong(ValueError):
    """A whole number of more digits than Python reads or writes in decimal."""


def _core(text: str) -> tuple[str, Any]:
    """The kind (null, bool, int, float or str) and value the core schema gives ``text``."""
    if text in _NULLS:
        return "null", None
    if text in _BOOLS:
        return "bool", _BOOLS[text]
    whole = _whole(text)
    if whole is not None:
        return "int", whole
    real = _real(text)
    if real is not None:
        return "float", real
    return "str", text


def _whole(text: str) -> int | None:
    if _DECIMAL.fullmatch(text):
        if len(text.lstrip("+-")) > _MAX_DIGITS:
            raise _TooLong(text)
        return int(text)
    if _OCTAL.fullmatch(text):
        return _written(int(text[2:], 8), text)
    if _HEX.fullmatch(text):
        return _written(int(text[2:], 16), text)
    return None


def _written(value: int, text: str) -> int:
    """``value``, which Python reads in any length in octal or hex, but writes in decimal only
    as long as it reads one."""
    if value >= _TOO_BIG:
        raise _TooLong(text)
    return value


def _real(text: str) -> float | None:
    if _FLOAT.fullmatch(text):
        return float(text)
    if _INFINITY.fullmatch(text):
        return -math.inf if text.startswith("-") else math.inf
    if _NAN.fullmatch(text):
        return math.nan
    return None


def _as_float(value: int | float) -> float:
    """``value`` as a float: a whole number too big for one is infinity, as ``1e400`` is."""
    try:
        return float(value)
    except OverflowError:
        return math.inf if value > 0 else -math.inf


# Blocks ------------------------------------------------------------------------------------


def _folded(lines: list[str]) -> str:
    """A ``>`` block's lines as one text: a line break between two lines of text becomes a
    space, unless empty lines come between them (each is a line break), or either line
    is more indented (starts with a space or tab), whose breaks are all kept."""
    leading = 0
    while lines[leading] == "":
        leading += 1
    previous = lines[leading]
    pieces = ["\n" * leading, previous]
    empty = 0
    for line in lines[leading + 1 :]:
        if line == "":
            empty += 1
            continue
        if previous[0] not in " \t" and line[0] not in " \t":
            pieces.append(" " if empty == 0 else "\n" * empty)
        else:
            pieces.append("\n" * (empty + 1))
        pieces.append(line)
        previous = line
        empty = 0
    return "".join(pieces)


def _chomped(body: str, *, text: bool, ended: bool, trailing: int, chomp: str) -> str:
    """A block's text with its ending as ``chomp`` says: ``strip`` keeps no final line
    break, ``clip`` one, and ``keep`` every one, the empty lines after it included."""
    if chomp == "strip":
        return body
    if not text:
        return "\n" * trailing if chomp == "keep" else ""
    end = "\n" if ended else ""
    if chomp == "clip":
        return body + end
    return body + end + "\n" * trailing


def _leading_spaces(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _paired(text: str) -> str:
    """``text`` with each surrogate pair (as a \\u escape writes one) joined into the one
    character it stands for. A lone surrogate is left as it is."""
    if not _SURROGATE.search(text):
        return text
    return text.encode("utf-16", "surrogatepass").decode("utf-16", "surrogatepass")


# Reading -----------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Scalar:
    """A scalar as written, before it is typed: plain text is typed by the core schema,
    and quoted text and blocks are strings."""

    text: str
    plain: bool
    at: int


@dataclass(frozen=True)
class _Props:
    """A node's anchor and tag (either may be empty), and where they were written."""

    anchor: str
    tag: str
    at: int


@dataclass(frozen=True)
class _Flow:
    """A node read inside [ ] or { }, and what it gives as a key: its text when it is
    plain or quoted text with no anchor or tag, else None, and ``why`` it cannot be one.
    ``json_like`` (quoted, or a collection) lets a ':' follow it with no space."""

    value: Any
    key: str | None = None
    plain: bool = False
    json_like: bool = False
    why: str = ""
    explicit: bool = False
    at: int = 0  # where a scalar starts


class _Entries:
    """A map as it is read: its entries in order, and the ``<<`` merges among them."""

    def __init__(self, reader: _Reader) -> None:
        self._reader = reader
        # Each key (None for a merge), its value, and where the two were written.
        self._entries: list[tuple[str | None, Any, int, int | None]] = []
        self._first: dict[str, int] = {}

    def add(self, key: str, plain: bool, value: Any, at: int, value_at: int | None) -> None:
        """Add ``key`` (written at ``at``, its value at ``value_at``, or nowhere when it
        has none), warning when it was given before."""
        if key in self._first:
            self._reader.duplicate(key, self._first[key], at)
        else:
            self._first[key] = at
        if plain and key == "<<":
            self._entries.append((None, self._reader.merged(value, at), at, value_at))
        else:
            self._entries.append((key, value, at, value_at))

    def build(self) -> dict[str, Any]:
        """The map. A ``<<`` merge puts the keys of the maps it names where it stands,
        but not a key the map sets itself, wherever that is, nor one an earlier merge
        gave: the first map named wins."""
        own = {key for key, _value, _at, _value_at in self._entries if key is not None}
        mapping: dict[str, Any] = {}
        places: dict[str, _Written] = {}
        for key, value, at, value_at in self._entries:
            if key is not None:
                mapping[key] = value
                places[key] = (at, value_at)
            else:
                self._merge(value, own, mapping, places, at)
        self._reader.placed_map(mapping, places)
        return mapping

    def _merge(
        self,
        sources: list[dict[str, Any]],
        own: set[str],
        mapping: dict[str, Any],
        places: dict[str, _Written],
        at: int,
    ) -> None:
        for source in sources:
            written = self._reader.map_places(source)
            for merged_key, merged_value in source.items():
                if merged_key not in own and merged_key not in mapping:
                    mapping[merged_key] = merged_value
                    places[merged_key] = written.get(merged_key, (at, None))


class _Reader:
    """One pass over a YAML stream, by recursive descent: ``pos`` is how far it has read.

    ``parent`` throughout is the indent of the map or list a node is in (-1 at the top):
    its lines below its first must be indented more than that.
    """

    def __init__(self, text: str, *, plains: dict[int, tuple[str, bool]] | None = None) -> None:
        if not text.strip(" \t\n"):
            raise InputError("the input is empty")
        self.text = text
        self.pos = 0
        self.notes: list[Note] = []
        # Each plain key and value with no tag, by where it starts, when checking (scan).
        self._plains = plains
        # Where each map's keys and values, each list's items and each document start, by
        # the map or list, when checking: the offsets each holds are its entries' own.
        self._maps: dict[int, dict[str, _Written]] = {}
        self._lists: dict[int, list[int]] = {}
        self._roots: list[int] = []
        # Where the node the last _value or _below read starts, or None when it was empty.
        self._start: int | None = None
        self._starts = [0, *(found.end() for found in re.finditer("\n", text))]
        self._anchors: dict[str, Any] = {}
        self._open: set[str] = set()  # anchors whose node is still being read
        self._measured: dict[int, tuple[int, int]] = {}  # an aliased value's size and depth
        self._expanded = 0
        self._depth = 0
        unprintable = _UNPRINTABLE.search(text)
        if unprintable:
            raise self._fail(
                "control-character",
                f"not YAML: a control character (U+{ord(unprintable.group()):04X})",
                at=unprintable.start(),
                why="YAML allows none in a file",
                hint="write it inside double quotes as an escape, such as \\u0007",
            )

    # The stream --------------------------------------------------------------------------

    def read(self) -> list[Any]:
        """Every document in the stream, in order."""
        documents: list[Any] = []
        while self._next_content():
            if self._marker() == "...":
                self._document_end()
                continue
            documents.append(self._document())
        return documents

    def _document(self) -> Any:
        self._anchors = {}
        start = self.pos
        if self._directives() or self._marker() == "---":
            if self._marker() != "---":
                raise self._fail("not-yaml", "not YAML: directives with no --- after them")
            start = self.pos  # the ---, unless a value follows it
            self.pos += 3
            value = self._value(-1, compact=True, in_map=False)
            if self._start is not None:
                start = self._start
        else:
            value = self._node(-1, compact=True, in_map=False)
        self._roots.append(start)
        if self._next_content() and self._marker() != "---":
            if self._marker() != "...":
                raise self._fail(
                    "not-yaml",
                    "not YAML: more after the document has ended",
                    why="a stream starts each document after the first with ---",
                )
            self._document_end()
        return value

    def _document_end(self) -> None:
        self.pos += 3
        if not self._line_ends():
            raise self._fail("not-yaml", "not YAML: more on the line after ...")

    def _directives(self) -> bool:
        """Read the ``%`` lines that may start a document; whether there were any."""
        found = False
        while self._peek() == "%" and self._column() == 0:
            self._directive()
            found = True
            if not self._next_content():
                raise self._fail("not-yaml", "not YAML: directives with no document after them")
        return found

    def _directive(self) -> None:
        start = self.pos
        end = self.text.find("\n", start)
        end = len(self.text) if end < 0 else end
        version = _DIRECTIVE.fullmatch(self.text, start, end)
        if version is None:
            name = self.text[start : self._end_of(_DIRECTIVE_NAME, start)]
            raise self._fail(
                "directive", f"the directive {name}", why="only %YAML is read", at=start
            )
        if version.group(1) != "1.2":
            self._note(
                start,
                "warning",
                "yaml-version",
                f"a %YAML {version.group(1)} directive, but this reads YAML 1.2, where yes "
                "and on are strings and 010 is ten",
            )
        self.pos = end

    # Block nodes -------------------------------------------------------------------------

    def _value(self, parent: int, *, compact: bool, in_map: bool) -> Any:
        """The node after a key's colon, an item's dash or ``---``: on the same line, or
        on the lines below if they are indented more than ``parent``; null if neither."""
        if self._line_ends():
            return self._below(parent, in_map=in_map)
        start = self.pos
        value = self._node(parent, compact=compact, in_map=in_map)
        self._start = start  # after reading, as the nodes inside set it too
        return value

    def _below(self, parent: int, *, in_map: bool, held: _Props | None = None) -> Any:
        """The node on the lines below, if indented more than ``parent``. A key's value may
        also be a list at the key's own indent (``in_map``), as YAML allows. ``held`` is
        an anchor or tag written alone on the line before, for this node."""
        start: int | None = None
        if not self._next_content() or self._marker():
            value = self._finish(held, _Scalar("", True, self.pos))
        elif self._column() > parent:
            start = self.pos
            value = self._node(parent, compact=True, in_map=False, held=held)
        elif self._column() == parent and in_map and self._at_dash():
            start = self.pos
            value = self._finish(held, self._block_sequence(self._column(), in_map=True))
        else:
            value = self._finish(held, _Scalar("", True, self.pos))
        self._start = start
        return value

    def _node(self, parent: int, *, compact: bool, in_map: bool, held: _Props | None = None) -> Any:
        """The node whose first character is here. ``compact`` lets a map or list start
        on this line, as at the start of a line or after a dash."""
        column = self._column()
        if compact and self._at_dash():
            return self._finish(held, self._block_sequence(column, in_map=False))
        if compact and (self._key_ahead() or self._explicit_key_here()):
            return self._finish(held, self._block_mapping(column))
        props = self._properties(held)
        if props is not held and self._line_ends():
            return self._below(parent, in_map=in_map, held=props)
        return self._inline(parent, compact=compact, props=props)

    def _inline(self, parent: int, *, compact: bool, props: _Props | None) -> Any:
        """A node that starts on this line and is not a map or list in block style: a
        scalar, a block, a flow collection or an alias."""
        start = self.pos
        self._refuse_collection(compact=compact)
        char = self._peek()
        if char == "*":
            value = self._alias_with(props)
            self._line_done("an alias", start)
            return value
        if char in ("|", ">"):
            return self._finish(props, self._block_scalar(parent))
        return self._finish(props, self._block_flow_or_scalar(parent, start))

    def _refuse_collection(self, *, compact: bool) -> None:
        """Refuse a map or list in block style where one cannot start."""
        if self._key_ahead():
            if compact:
                raise self._fail("complex-key", "an anchor or tag on a key", why=_KEY_WHY)
            raise self._fail(
                "not-yaml",
                "not YAML: a map starting on the line of its key",
                why="start it on the next line, indented",
            )
        if self._at_dash():
            raise self._fail(
                "not-yaml",
                "not YAML: a list starting on the line of its key",
                why="start it on the next line",
            )

    def _block_flow_or_scalar(self, parent: int, start: int) -> Any:
        char = self._peek()
        if char in ("[", "{"):
            collection = self._flow_collection()
            self._line_done("a list or map", start)
            return collection
        if char in ('"', "'"):
            scalar = _Scalar(self._quoted(), False, start)
            self._line_done("a quoted string", start)
            return scalar
        self._refuse_explicit_key()
        return _Scalar(self._plain(parent, flow=False), True, start)

    def _line_done(self, what: str, start: int) -> None:
        """After a node in block style: nothing but a comment may follow on its line."""
        if self._line_ends():
            return
        if self._peek() == ":":
            raise self._fail("complex-key", f"{what} as a key", at=start, why=_KEY_WHY)
        raise self._fail("not-yaml", "not YAML: more on the line after a complete value")

    def _block_mapping(self, indent: int) -> dict[str, Any]:
        entries = _Entries(self)
        self._enter()
        while True:
            at = self.pos
            if self._explicit_key_here():
                key, plain, value = self._explicit_entry(indent)
            else:
                self._refuse_non_key()
                key, plain = self._block_key()
                value = self._value(indent, compact=False, in_map=True)
            entries.add(key, plain, value, at, self._start)
            if not self._next_at(indent):
                break
        self._depth -= 1
        return entries.build()

    def _block_key(self) -> tuple[str, bool]:
        """A key and its colon, already known to be here: the key's text, and whether it
        was plain (only a plain ``<<`` merges)."""
        if self._peek() in ('"', "'"):
            key, plain = self._quoted(), False
        else:
            end = self._end_of(_PLAIN_BLOCK, self.pos)
            key, plain = self.text[self.pos : end].rstrip(" \t"), True
            self._seen(key, self.pos, key=True)
            self.pos = end
        self._skip_spaces()
        self.pos += 1  # the colon
        return key, plain

    def _explicit_key_here(self) -> bool:
        return self._peek() == "?" and self._peek(1) in _AFTER_INDICATOR

    def _explicit_entry(self, indent: int) -> tuple[str, bool, Any]:
        """``? key`` and, on a line of its own at the same indent, ``: value``: how YAML
        writes a key over several lines. The key must still be text."""
        question = self.pos
        self.pos += 1
        key, plain = self._explicit_key(indent, question)
        self._start = None  # until a value is read
        if not self._next_content() or self._marker() or self._column() != indent:
            return key, plain, None
        if not self._colon_at(self.pos):
            return key, plain, None
        self.pos += 1
        return key, plain, self._value(indent, compact=True, in_map=True)

    def _explicit_key(self, indent: int, question: int) -> tuple[str, bool]:
        """The text of an explicit key: plain, quoted or a block, on its line or below.
        ``question`` is where its ? is."""
        if self._line_ends() and (
            not self._next_content() or self._marker() or self._column() <= indent
        ):
            raise self._fail(_NO_KEY[0], _NO_KEY[1], at=question, why=_KEY_WHY)
        start = self.pos
        char = self._peek()
        if char in _NOT_KEYS or self._at_dash() or self._key_ahead():
            raise self._fail("complex-key", "an explicit key (?) that is not text", why=_KEY_WHY)
        if char in ('"', "'"):
            key, plain = self._quoted(), False
        elif char in ("|", ">"):
            key, plain = self._block_scalar(indent).text, False
        else:
            key, plain = self._plain(indent, flow=False), True
            self._seen(key, start, key=True)
        self._line_done("an explicit key", start)
        return key, plain

    def _refuse_non_key(self) -> None:
        if self._key_ahead():
            return
        if self._at_dash():
            raise self._fail("not-yaml", "not YAML: a list item among the keys of a map")
        refused = _NOT_KEYS.get(self._peek())
        if refused is not None:
            raise self._fail("complex-key", refused, why=_KEY_WHY)
        raise self._fail("not-yaml", "not YAML: a line in a map with no key: on it")

    def _block_sequence(self, indent: int, *, in_map: bool) -> list[Any]:
        """A list in block style at ``indent``. ``in_map``: it is a key's value at the
        key's own indent, so a line there with no dash is the map's next key."""
        items: list[Any] = []
        starts: list[int] = []
        self._enter()
        while True:
            dash = self.pos
            self.pos += 1
            items.append(self._value(indent, compact=True, in_map=False))
            starts.append(dash if self._start is None else self._start)
            if not self._next_at(indent):
                break
            if not self._at_dash():
                if in_map:
                    break
                raise self._fail("not-yaml", "not YAML: a line among a list's items with no -")
        self._depth -= 1
        self.placed_list(items, starts)
        return items

    def _next_at(self, indent: int) -> bool:
        """After an entry or item: whether the next is at ``indent``. Less indented means
        the map or list has ended; more lines up with nothing."""
        if not self._next_content() or self._marker():
            return False
        column = self._column()
        if column > indent:
            raise self._fail(
                "not-yaml",
                f"not YAML: indented {column} spaces",
                why="that lines up with nothing above it",
            )
        return column == indent

    def _enter(self) -> None:
        self._depth += 1
        if self._depth > DEPTH_LIMIT:
            raise self._fail("too-deep", f"maps and lists nested more than {DEPTH_LIMIT} deep")

    # Properties, aliases and types -------------------------------------------------------

    def _properties(self, held: _Props | None) -> _Props | None:
        """The anchor and tag written here, in either order; else ``held``, those written
        alone on the line before for this node."""
        start = self.pos
        anchor = tag = ""
        while self._peek() in ("&", "!"):
            if self._peek() == "&" and not anchor:
                anchor = self._anchor()
            elif self._peek() == "!" and not tag:
                tag = self._tag()
            else:
                raise self._fail("not-yaml", "not YAML: a second anchor or tag for one value")
            self._skip_spaces()
        if not anchor and not tag:
            return held
        if held is not None:
            raise self._fail("not-yaml", "not YAML: a second anchor or tag for one value", at=start)
        if anchor:
            self._open.add(anchor)
        return _Props(anchor, tag, start)

    def _anchor(self) -> str:
        at = self.pos
        self.pos += 1
        name = self._name()
        if not name:
            raise self._fail("not-yaml", "not YAML: an & with no name after it", at=at)
        return name

    def _tag(self) -> str:
        at = self.pos
        if self.text.startswith("!<", at):
            tag = self._verbatim_tag()
        else:
            self.pos = self._end_of(_TAG, at)
            tag = self.text[at : self.pos]
        if tag not in _TAGS:
            older = tag.startswith("!!")
            raise self._fail(
                "tag",
                f"the tag {tag}",
                at=at,
                why="YAML 1.1 had that type, but 1.2's core schema has not"
                if older
                else "YAML 1.2's core schema has no such type",
                hint=None if older else _TAG_HINT,
            )
        return tag

    def _verbatim_tag(self) -> str:
        """A tag written ``!<...>``, as its short form when it is the core schema's."""
        at = self.pos
        close = self.text.find(">", at)
        line_end = self.text.find("\n", at)
        if close < 0 or 0 <= line_end < close:
            raise self._fail("not-yaml", "not YAML: a !< tag with no > to close it")
        name = self.text[at + 2 : close]
        self.pos = close + 1
        if name.startswith(_CORE_PREFIX):
            return "!!" + name.removeprefix(_CORE_PREFIX)
        return f"!<{name}>"

    def _alias_with(self, props: _Props | None) -> Any:
        if props is not None:
            raise self._fail("not-yaml", "not YAML: an alias with an anchor or tag of its own")
        return self._alias()

    def _alias(self) -> Any:
        at = self.pos
        self.pos += 1
        name = self._name()
        if not name:
            raise self._fail("not-yaml", "not YAML: a * with no name after it", at=at)
        if name in self._open:
            raise self._fail(
                "recursive-alias", f"the alias *{name}", at=at, why="it is inside what it names"
            )
        if name not in self._anchors:
            raise self._fail(
                "unknown-alias", f"the alias *{name}", at=at, why=f"no &{name} comes before it"
            )
        value = self._anchors[name]
        self._count(value, at)
        return value

    def _count(self, value: Any, at: int) -> None:
        """Count what an alias stands for against the limits."""
        size, depth = self._measure(value)
        self._expanded += size
        if self._expanded > ALIAS_LIMIT:
            raise self._fail(
                "alias-limit",
                "an alias",
                at=at,
                why=f"aliases here stand for more than {ALIAS_LIMIT:,} values",
                hint="this is a YAML bomb (a billion laughs), or a file far bigger than it looks",
            )
        if self._depth + depth > DEPTH_LIMIT:
            raise self._fail(
                "too-deep", f"maps and lists nested more than {DEPTH_LIMIT} deep", at=at
            )

    def _measure(self, value: Any) -> tuple[int, int]:
        """How many values ``value`` holds, itself included, and how deep it nests."""
        if not isinstance(value, dict | list):
            return 1, 0
        known = self._measured.get(id(value))
        if known is not None:
            return known
        size, depth = 1, 0
        for child in value.values() if isinstance(value, dict) else value:
            child_size, child_depth = self._measure(child)
            size += child_size
            depth = max(depth, child_depth)
        self._measured[id(value)] = (size, depth + 1)
        return size, depth + 1

    def _finish(self, props: _Props | None, node: Any) -> Any:
        """``node`` as a value: a scalar typed (by its tag, or by the core schema when
        plain), a collection checked against its tag, and its anchor set."""
        if isinstance(node, _Scalar):
            value = self._scalar_value(node, props)
        else:
            value = self._collection_value(node, props)
        if props is not None and props.anchor:
            self._anchors[props.anchor] = value
            self._open.discard(props.anchor)
        return value

    def _collection_value(self, node: Any, props: _Props | None) -> Any:
        tag = props.tag if props else ""
        if tag in ("", "!") or (tag, type(node)) in (("!!map", dict), ("!!seq", list)):
            return node
        kind = "map" if isinstance(node, dict) else "list"
        at = props.at if props else self.pos
        raise self._fail("tag-value", f"the tag {tag} on a {kind}", at=at)

    def _scalar_value(self, scalar: _Scalar, props: _Props | None) -> Any:
        tag = props.tag if props else ""
        if tag in ("!", "!!str") or (not tag and not scalar.plain):
            return scalar.text
        try:
            kind, value = _core(scalar.text)
        except _TooLong:
            raise self._fail(
                "number", f"a number of more than {_MAX_DIGITS} digits", at=scalar.at
            ) from None
        if props is None or not tag:
            self._seen(scalar.text, scalar.at, key=False)
            return value
        # An empty value has no place of its own, so an error about one points at its tag.
        given, at = (repr(scalar.text), scalar.at) if scalar.text else ("nothing", props.at)
        wanted = _TAG_KINDS.get(tag)
        if wanted is None:
            raise self._fail("tag-value", f"the tag {tag} on {given}", at=at)
        kinds, name = wanted
        if kind not in kinds:
            raise self._fail(
                "tag-value", f"the tag {tag} on {given}", at=at, why=f"that is not {name}"
            )
        return _as_float(value) if tag == "!!float" else value

    def merged(self, value: Any, at: int) -> list[dict[str, Any]]:
        """The maps a ``<<`` merges in: one, or a list of them."""
        sources = value if isinstance(value, list) else [value]
        if not all(isinstance(source, dict) for source in sources):
            raise self._fail(
                "merge", "a <<", at=at, why="it merges in a map or a list of maps, nothing else"
            )
        return sources

    def duplicate(self, key: str, first: int, at: int) -> None:
        """Warn of ``key`` given again at ``at``, first given at ``first``."""
        line, column = self.place(first)
        self._note(
            at,
            "warning",
            "duplicate-key",
            f'the key "{key}" again (first at line {line}, column {column}): YAML forbids '
            "it, and readers keep the last, as this does, or refuse the file",
        )

    # Scalars -----------------------------------------------------------------------------

    def _block_scalar(self, parent: int) -> _Scalar:
        at = self.pos
        folded = self._peek() == ">"
        self.pos += 1
        chomp, explicit = self._block_header()
        lines, trailing, ended = self._block_lines(parent, explicit)
        body = (_folded(lines) if folded else "\n".join(lines)) if lines else ""
        text = _chomped(body, text=bool(lines), ended=ended, trailing=trailing, chomp=chomp)
        return _Scalar(text, False, at)

    def _block_header(self) -> tuple[str, int]:
        """A block's chomping indicator and indentation indicator, in either order."""
        chomp, explicit = "clip", 0
        for _ in range(2):
            char = self._peek()
            if char in ("+", "-") and chomp == "clip":
                chomp = "keep" if char == "+" else "strip"
            elif char in _DIGITS and not explicit:
                explicit = int(char)
            elif char == "0":
                raise self._fail("not-yaml", "not YAML: an indentation indicator of 0")
            else:
                break
            self.pos += 1
        if not self._line_ends():
            raise self._fail(
                "not-yaml",
                "not YAML: more on the line after a block's | or >",
                why="the block starts on the next line",
            )
        return chomp, explicit

    def _block_lines(self, parent: int, explicit: int) -> tuple[list[str], int, bool]:
        """A block's lines after its header, without the block's indent (empty ones
        empty), up to its last line of text; then how many empty lines follow that, and
        whether that last line ended with a line break."""
        if self._peek() == "":
            return [], 0, False
        start = self.pos + 1
        indent = max(parent, 0) + explicit if explicit else self._block_indent(start, parent)
        lines: list[str] = []
        empty = 0
        ended = False
        at = start
        while at < len(self.text):
            end = self._line_end(at)
            line = self.text[at:end]
            if not line.strip(" ") and len(line) <= indent:
                empty += end < len(self.text)
            elif _leading_spaces(line) >= indent:
                lines.extend([""] * empty)
                lines.append(line[indent:])
                empty = 0
                ended = end < len(self.text)
            else:
                break
            self.pos = end
            at = end + 1
        return lines, empty, ended

    def _block_indent(self, start: int, parent: int) -> int:
        """A block's indent, from its first line of text. Empty lines before that may not
        be indented more."""
        least = max(parent + 1, 1)
        widest = 0
        at = start
        while at < len(self.text):
            end = self._line_end(at)
            line = self.text[at:end]
            if line.strip(" "):
                spaces = _leading_spaces(line)
                if spaces < least:
                    break
                if widest > spaces:
                    raise self._fail(
                        "not-yaml",
                        "not YAML: a block's first line of text",
                        at=at + spaces,
                        why="an empty line before it is indented more",
                    )
                return spaces
            widest = max(widest, len(line))
            at = end + 1
        return max(least, widest)

    def _quoted(self) -> str:
        return self._double_quoted() if self._peek() == '"' else self._single_quoted()

    def _double_quoted(self) -> str:
        start = self.pos
        self.pos += 1
        parts: list[str] = []
        while True:
            end = self._end_of(_DOUBLE_RUN, self.pos)
            chunk = self.text[self.pos : end]
            self.pos = end
            char = self._peek()
            parts.append(chunk.rstrip(" \t") if char == "\n" else chunk)
            if char == '"':
                self.pos += 1
                return _paired("".join(parts))
            if char == "\\":
                parts.append(self._escape(start))
            elif char == "\n":
                parts.append(self._quoted_break(start, escaped=False))
            else:
                raise self._unclosed(start)

    def _escape(self, start: int) -> str:
        at = self.pos
        code = self._peek(1)
        if code == "\n":
            self.pos += 1
            return self._quoted_break(start, escaped=True)
        if code == "":
            raise self._unclosed(start)
        self.pos += 2
        if code in _ESCAPES:
            return _ESCAPES[code]
        if code in _HEX_ESCAPES:
            return self._hex_escape(at, code)
        raise self._fail("not-yaml", f"not YAML: \\{code} is not an escape YAML has", at=at)

    def _hex_escape(self, at: int, code: str) -> str:
        digits = _HEX_ESCAPES[code]
        written = self.text[self.pos : self.pos + digits]
        if len(written) != digits or not _HEX_DIGITS.fullmatch(written):
            raise self._fail(
                "not-yaml", f"not YAML: \\{code} needs {digits} hex digits after it", at=at
            )
        self.pos += digits
        value = int(written, 16)
        if value > 0x10FFFF:
            raise self._fail("not-yaml", f"not YAML: \\{code}{written} is past Unicode", at=at)
        return chr(value)

    def _quoted_break(self, start: int, *, escaped: bool) -> str:
        """The line breaks inside a quoted string, from here: one becomes a space, and
        each empty line after it a line break. After a backslash, the first is dropped."""
        breaks = 0
        while self._peek() == "\n":
            self.pos += 1
            breaks += 1
            if self._marker():
                raise self._unclosed(start)
            self._skip_spaces()
        if self._peek() == "":
            raise self._unclosed(start)
        if escaped or breaks > 1:
            return "\n" * (breaks - 1)
        return " "

    def _single_quoted(self) -> str:
        start = self.pos
        self.pos += 1
        parts: list[str] = []
        while True:
            end = self._end_of(_SINGLE_RUN, self.pos)
            chunk = self.text[self.pos : end]
            self.pos = end
            char = self._peek()
            if char == "\n":
                parts.append(chunk.rstrip(" \t"))
                parts.append(self._quoted_break(start, escaped=False))
            elif char == "'" and self._peek(1) == "'":
                parts.append(chunk + "'")
                self.pos += 2
            elif char == "'":
                self.pos += 1
                return "".join([*parts, chunk])
            else:
                raise self._unclosed(start)

    def _unclosed(self, start: int) -> NotYamlError:
        return self._fail(
            "unclosed-quote", "not YAML: the quoted string", at=start, why="it never closes"
        )

    def _plain(self, parent: int, *, flow: bool) -> str:
        """Plain text, over as many lines as continue it: a line break between lines
        becomes a space, and each empty line between them a line break."""
        start = _PLAIN_START_FLOW if flow else _PLAIN_START_BLOCK
        if not start.match(self.text, self.pos):
            raise self._cannot_start()
        text = self._plain_line(flow)
        while True:
            back = self.pos
            breaks = self._plain_continues(parent, flow=flow)
            if not breaks:
                self.pos = back
                return text
            text += " " if breaks == 1 else "\n" * (breaks - 1)
            text += self._plain_line(flow)

    def _plain_line(self, flow: bool) -> str:
        end = self._end_of(_PLAIN_FLOW if flow else _PLAIN_BLOCK, self.pos)
        line = self.text[self.pos : end].rstrip(" \t")
        self.pos += len(line)
        return line

    def _plain_continues(self, parent: int, *, flow: bool) -> int:
        """How many line breaks there are before the line that continues plain text,
        moving to that line's text; 0 when the text does not continue."""
        self._skip_spaces()
        breaks = 0
        indent = 0
        while self._peek() == "\n":
            self.pos += 1
            breaks += 1
            if self._marker():
                return 0
            line_start = self.pos
            self._skip_spaces()
            indent = _leading_spaces(self.text[line_start : self.pos])
        if self._peek() in ("", "#"):
            return 0
        if flow:
            ends = self._peek() in _FLOW_INDICATORS or self._colon_at(self.pos)
        else:
            ends = indent <= parent or self._key_ahead()
        return 0 if ends else breaks

    def _cannot_start(self) -> NotYamlError:
        what, why = _CANNOT_START.get(self._peek(), ("no value here", ""))
        return self._fail("not-yaml", "not YAML: " + what, why=why)

    def _refuse_explicit_key(self) -> None:
        if self._peek() == "?" and self._peek(1) in _AFTER_INDICATOR:
            raise self._fail("complex-key", "an explicit key (?)", why=_KEY_WHY)

    # Flow collections --------------------------------------------------------------------

    def _flow_collection(self) -> Any:
        start = self.pos
        self._enter()
        self.pos += 1
        if self.text[start] == "[":
            collection: Any = self._flow_sequence(start)
        else:
            collection = self._flow_mapping(start)
        self._depth -= 1
        return collection

    def _flow_sequence(self, start: int) -> list[Any]:
        items: list[Any] = []
        starts: list[int] = []
        while self._flow_more(start, "]"):
            at = self.pos
            node = self._flow_node(start, "]")
            if self._flow_colon(node, start, "]"):
                key = self._flow_key(node, at)
                self.pos += 1
                items.append(self._pair(key, self._flow_value(start, "]"), at))
            elif node.explicit:
                self._start = None
                items.append(self._pair(self._flow_key(node, at), None, at))
            else:
                items.append(node.value)
            starts.append(at)
            self._flow_separator(start, "]")
        self.placed_list(items, starts)
        return items

    def _pair(self, key: str, value: Any, at: int) -> dict[str, Any]:
        """A single key and value in a flow list, ``[a: 1]``: a map of its own."""
        pair = {key: value}
        self.placed_map(pair, {key: (at, self._start)})
        return pair

    def _flow_mapping(self, start: int) -> dict[str, Any]:
        entries = _Entries(self)
        while self._flow_more(start, "}"):
            at = self.pos
            node = self._flow_node(start, "}")
            key = self._flow_key(node, at)
            value = None
            self._start = None
            if self._flow_colon(node, start, "}"):
                self.pos += 1
                value = self._flow_value(start, "}")
            entries.add(key, node.plain, value, at, self._start)
            self._flow_separator(start, "}")
        return entries.build()

    def _flow_more(self, start: int, close: str) -> bool:
        """Whether another entry follows, past spaces and comments; False once ``close``
        is read."""
        self._flow_space(start, close)
        if self._peek() == close:
            self.pos += 1
            return False
        return True

    def _flow_separator(self, start: int, close: str) -> None:
        self._flow_space(start, close)
        if self._peek() == ",":
            self.pos += 1
        elif self._peek() != close:
            raise self._fail("not-yaml", f"not YAML: no , or {close} after a value")

    def _flow_space(self, start: int, close: str) -> None:
        if not self._next_content(flow=True) or self._marker():
            raise self._fail(
                "not-yaml", f"not YAML: the {self.text[start]} never closed by {close}", at=start
            )

    def _flow_colon(self, node: _Flow, start: int, close: str) -> bool:
        """Whether a ':' follows ``node``, making it a key: with a space after it, or
        right after a quoted string or collection, as JSON writes one."""
        self._flow_space(start, close)
        if self._peek() != ":":
            return False
        after = self._peek(1)
        return node.json_like or after in _AFTER_INDICATOR or after in _FLOW_INDICATORS

    def _flow_key(self, node: _Flow, at: int) -> str:
        if node.key is None:
            raise self._fail("complex-key", node.why, at=at, why=_KEY_WHY)
        if node.plain:
            self._seen(node.key, node.at, key=True)  # in place of the value it was read as
        return node.key

    def _flow_value(self, start: int, close: str) -> Any:
        self._flow_space(start, close)
        if self._peek() in (",", close):
            self._start = None
            return None
        at = self.pos
        value = self._flow_node(start, close).value
        self._start = at
        return value

    def _flow_node(self, start: int, close: str) -> _Flow:
        at = self.pos
        props = self._properties(None)
        if props is not None:
            self._flow_space(start, close)
            if self._peek() in (",", close) or self._colon_at(self.pos):
                empty = self._finish(props, _Scalar("", True, at))
                return _Flow(empty, why="an anchor or tag on a key")
        char = self._peek()
        if char == "?" and props is None and self._peek(1) in (*_AFTER_INDICATOR, ",", close):
            question = self.pos
            self.pos += 1
            self._flow_space(start, close)
            if self._peek() in (",", close):
                raise self._fail(_NO_KEY[0], _NO_KEY[1], at=question, why=_KEY_WHY)
            return replace(self._flow_node(start, close), explicit=True)
        if char == "*":
            return _Flow(self._alias_with(props), why="an alias as a key")
        if char in ("[", "{"):
            collection = self._finish(props, self._flow_collection())
            return _Flow(collection, json_like=True, why="a list or map as a key")
        return self._flow_scalar(props, at)

    def _flow_scalar(self, props: _Props | None, at: int) -> _Flow:
        quoted = self._peek() in ('"', "'")
        if quoted:
            scalar = _Scalar(self._quoted(), False, at)
        else:
            self._refuse_explicit_key()
            scalar = _Scalar(self._plain(-1, flow=True), True, at)
        key = scalar.text if props is None else None
        value = self._finish(props, scalar)
        return _Flow(value, key, scalar.plain, quoted, "an anchor or tag on a key", at=scalar.at)

    # Where reading is --------------------------------------------------------------------

    def _peek(self, ahead: int = 0) -> str:
        """The character ``ahead`` of where reading has reached; empty past the end."""
        at = self.pos + ahead
        return self.text[at : at + 1]

    def _end_of(self, pattern: re.Pattern[str], at: int) -> int:
        found = pattern.match(self.text, at)
        return found.end() if found else at

    def _line_end(self, at: int) -> int:
        end = self.text.find("\n", at)
        return len(self.text) if end < 0 else end

    def _column(self, at: int | None = None) -> int:
        """How far into its line ``at`` (or where reading has reached) is, from 0."""
        offset = self.pos if at is None else at
        return offset - self._starts[bisect.bisect_right(self._starts, offset) - 1]

    def _seen(self, text: str, at: int, *, key: bool) -> None:
        """Keep a plain key or value, when checking. A flow key is read as a value first,
        and keeping it again as a key at the same place replaces that."""
        if self._plains is not None and text:
            self._plains[at] = (text, key)

    def placed_map(self, mapping: dict[str, Any], places: dict[str, _Written]) -> None:
        """Keep where each of a map's keys and values was written, when checking."""
        if self._plains is not None:
            self._maps[id(mapping)] = places

    def placed_list(self, items: list[Any], starts: list[int]) -> None:
        """Keep where each of a list's items starts, when checking."""
        if self._plains is not None:
            self._lists[id(items)] = starts

    def map_places(self, mapping: dict[str, Any]) -> dict[str, _Written]:
        """Where a map's keys and values were written, as kept."""
        return self._maps.get(id(mapping), {})

    def places(self, documents: list[Any]) -> Places:
        """Where each key and value in ``documents``, as read, was written."""
        return Places(documents, self._roots, self._maps, self._lists, self.place)

    def place(self, at: int) -> tuple[int, int]:
        """``at`` as a line and column, from 1."""
        line = bisect.bisect_right(self._starts, at)
        return line, at - self._starts[line - 1] + 1

    def _skip_spaces(self) -> None:
        self.pos = self._end_of(_SPACES, self.pos)

    def _line_ends(self) -> bool:
        """Whether nothing but spaces and a comment is left on this line, moving past them."""
        self._skip_spaces()
        if self._peek() == "#" and (self.pos == 0 or self.text[self.pos - 1] in " \t\n"):
            self.pos = self._line_end(self.pos)
        return self._peek() in ("", "\n")

    def _next_content(self, *, flow: bool = False) -> bool:
        """Move past spaces, comments and line breaks to the next content; False at the
        end. In block style a tab before content at the start of a line is refused."""
        while True:
            start = self.pos
            if not self._line_ends():
                if not flow and self._column(start) == 0 and "\t" in self.text[start : self.pos]:
                    raise self._fail(
                        "tab-indent",
                        "not YAML: a tab in the indentation",
                        at=self.text.index("\t", start),
                        hint="YAML indents with spaces only",
                    )
                return True
            if self._peek() == "":
                return False
            self.pos += 1

    def _marker(self) -> str:
        """``---`` or ``...`` when one starts here, at the start of a line; else empty."""
        mark = self.text[self.pos : self.pos + 3]
        if self._column() != 0 or mark not in ("---", "..."):
            return ""
        return mark if self.text[self.pos + 3 : self.pos + 4] in _AFTER_INDICATOR else ""

    def _at_dash(self) -> bool:
        return self._peek() == "-" and self._peek(1) in _AFTER_INDICATOR

    def _colon_at(self, at: int) -> bool:
        return self.text[at : at + 1] == ":" and self.text[at + 1 : at + 2] in _AFTER_INDICATOR

    def _key_ahead(self) -> bool:
        """Whether a key and its colon start here, on this line: plain or quoted text."""
        if self._peek() in ('"', "'"):
            end = self._quote_end(self.pos)
            return end is not None and self._colon_at(self._end_of(_SPACES, end))
        if not _PLAIN_START_BLOCK.match(self.text, self.pos):
            return False
        end = self._end_of(_PLAIN_BLOCK, self.pos)
        return self.text[end : end + 1] == ":"

    def _quote_end(self, at: int) -> int | None:
        """Just past the closing quote of the string opening at ``at``, if it closes on its
        own line."""
        quote = self.text[at]
        at += 1
        while at < len(self.text):
            char = self.text[at]
            if char == "\n":
                return None
            if char == "\\" and quote == '"':
                at += 1 if self.text[at + 1 : at + 2] == "\n" else 2
                continue
            if char == quote and quote == "'" and self.text[at + 1 : at + 2] == "'":
                at += 2
                continue
            if char == quote:
                return at + 1
            at += 1
        return None

    def _name(self) -> str:
        end = self._end_of(_NAME, self.pos)
        name = self.text[self.pos : end]
        self.pos = end
        return name

    def _note(self, at: int, severity: str, rule: str, message: str) -> None:
        line, column = self.place(at)
        self.notes.append(Note(line, column, severity, rule, message))

    def _fail(
        self,
        rule: str,
        what: str,
        *,
        at: int | None = None,
        why: str = "",
        hint: str | None = None,
    ) -> NotYamlError:
        """The error for ``what``, at ``at`` (or where reading has reached)."""
        line, column = self.place(self.pos if at is None else at)
        message = f"{what} at line {line}, column {column}" + (f": {why}" if why else "")
        detail = what + (f": {why}" if why else "")
        return NotYamlError(message, line=line, column=column, rule=rule, hint=hint, detail=detail)
