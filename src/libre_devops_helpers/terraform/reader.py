"""Terraform's configuration language read as far as the checks need: the attributes and
blocks of a text, and the exact place of each value, so that one can be changed without
touching the rest. Policy files and a module's own files read alike.

Not a parser, and no judge of what it reads: tfpolicy and terraform are. It follows strings,
the templates in them, brackets, comments and heredocs only to know where a value or a block
ends, and refuses only a text it cannot find its way through. ``terraform.hcl`` splits a
module's files into whole blocks, to move them; this looks inside them.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from libre_devops_helpers.core.errors import InputError

# What lies between attributes and blocks, and what may lie between the parts of one.
_SPACE = re.compile(r"(?:\s+|(?:#|//)[^\n]*|/\*.*?\*/)+", re.DOTALL)
_BLANK = re.compile(r"(?:[ \t]+|/\*.*?\*/)+", re.DOTALL)
_NAME = re.compile(r"[^\W\d][\w-]*")
# The parts of a value: a comment, a word of code, a heredoc, and a string's text, which
# stops at the start of a template and at the end of a line.
_COMMENT = re.compile(r"(?:#|//)[^\n]*|/\*.*?\*/", re.DOTALL)
_CODE = re.compile(r'(?:[^\s"#/<()\[\]{}]|/(?![/*])|<(?!<))+')
_HEREDOC = re.compile(
    r"<<-?(?P<end>[^\W\d][\w-]*)[ \t]*\r?\n(?:[^\n]*\n)*?[ \t]*(?P=end)(?=[ \t]*(?:\r?\n|\Z))"
)
_STRING_TEXT = re.compile(r'(?:[^"\\$%\r\n]|\\[^\r\n]|\$\$\{|%%\{|\$(?!\{)|%(?!\{))+')
_QUOTE = '"'
_TEMPLATE = "${"  # what is open inside a ${ } or a %{ }


class UnreadableError(InputError):
    """A text that cannot be read: the ``line`` of what is wrong, and the ``reason``."""

    def __init__(self, line: int, reason: str) -> None:
        super().__init__(f"line {line}: {reason}")
        self.line = line
        self.reason = reason


@dataclass(frozen=True)
class Value:
    """An attribute's value: its ``text`` as it is written, without a comment before or
    after it; where that starts and ends; the line it starts on; and ``bare``, the text
    without the comments inside it either, for a value that is looked into."""

    text: str
    start: int
    end: int
    line: int
    bare: str

    def string(self, key: str) -> str | None:
        """The string an object gives ``key``, written with = or a colon, and quoted or not;
        None when it gives it none."""
        found = re.search(rf'(?<![\w-]){key}"?\s*[=:]\s*"([^"]*)"', self.bare)
        return found[1] if found else None


@dataclass(frozen=True, kw_only=True)
class Body:
    """What a file or a block holds: its attributes, by name, and its blocks, in the order
    of the text."""

    attributes: dict[str, Value] = field(default_factory=dict)
    blocks: tuple[Block, ...] = ()

    def of(self, *types: str) -> list[Block]:
        """Its own blocks of these ``types``, in the order of the text."""
        return [block for block in self.blocks if block.type in types]

    def all_blocks(self) -> list[Block]:
        """Every block in it, however deep, in no order."""
        found = list(self.blocks)
        for block in found:  # which grows as it goes
            found += block.blocks
        return found


@dataclass(frozen=True, kw_only=True)
class Block(Body):
    """A block: its type, its labels, where it starts and on which line, and what it holds."""

    type: str
    labels: tuple[str, ...]
    start: int
    line: int

    @property
    def name(self) -> str:
        """The last label, which tells it from others of its type; its type without one."""
        return self.labels[-1] if self.labels else self.type


def read(text: str) -> Body:
    """What ``text``, a whole file, holds. An UnreadableError, with the line, when a string,
    a bracket or a block does not close, or something is neither an attribute nor a block."""
    file = _Open()
    within = [file]  # the file, then each block not closed yet
    at = _past(_SPACE, text, 0)
    while at < len(text):
        if text[at] == "}" and len(within) > 1:
            closed = within.pop()
            within[-1].blocks.append(closed.block(text))
            at += 1
        else:
            at = _statement(text, at, within)
        at = _past(_SPACE, text, at)
    if within[-1] is not file:
        raise UnreadableError(_line(text, within[-1].brace), "a block is not closed")
    return Body(attributes=file.attributes, blocks=tuple(file.blocks))


@dataclass
class _Open:
    """A block whose closing brace is still to come, or the file, which has none."""

    type: str = ""
    labels: tuple[str, ...] = ()
    start: int = 0
    brace: int = 0
    attributes: dict[str, Value] = field(default_factory=dict)
    blocks: list[Block] = field(default_factory=list)

    def block(self, text: str) -> Block:
        return Block(
            type=self.type,
            labels=self.labels,
            start=self.start,
            line=_line(text, self.start),
            attributes=self.attributes,
            blocks=tuple(self.blocks),
        )


def _statement(text: str, start: int, within: list[_Open]) -> int:
    """The attribute or the start of a block at ``start``, added to ``within``: where
    reading goes on."""
    found = _NAME.match(text, start)
    if found is None:
        reason = f"'{text[start]}' starts neither an attribute nor a block"
        raise UnreadableError(_line(text, start), reason)
    name = found.group()
    labels, at = _labels(text, found.end())
    if at == len(text):
        raise UnreadableError(_line(text, start), f"'{name}' has no value")
    if text[at] == "=" and not labels:
        value, at = _value(text, _past(_BLANK, text, at + 1))
        within[-1].attributes[name] = value
        return at
    if text[at] == "{":
        within.append(_Open(name, tuple(labels), start, at))
        return at + 1
    raise UnreadableError(_line(text, at), f"'{name}' is followed by neither '=' nor '{{'")


def _labels(text: str, at: int) -> tuple[list[str], int]:
    """The labels from ``at``, quoted or bare, and where what follows them starts."""
    labels: list[str] = []
    while True:
        at = _past(_BLANK, text, at)
        if text.startswith(_QUOTE, at):
            quoted, at = _value(text, at, label=True)
            labels.append(quoted.text[1:-1])
        elif bare := _NAME.match(text, at):
            labels.append(bare.group())
            at = bare.end()
        else:
            return labels, at


def _value(text: str, start: int, *, label: bool = False) -> tuple[Value, int]:
    """The value that starts at ``start``, and where reading goes on: the end of its line,
    or the brace that closes the block it is in. Inside brackets a value goes on over the
    end of a line. A quoted ``label`` is read as a value too, but ends with its string."""
    inside: list[tuple[str, int]] = []  # each quote, bracket and template open, and where
    kept: list[str] = []
    at = end = start
    while at < len(text) and (inside or (at == start if label else text[at] not in "\r\n)]}")):
        before = at
        if inside and inside[-1][0] == _QUOTE:
            at = end = _string_step(text, at, inside)
        elif comment := _COMMENT.match(text, at):
            at = comment.end()
            continue
        elif text[at].isspace():
            at += 1
        else:
            at = end = _code_step(text, at, inside)
        kept.append(text[before:at])
    if not inside:
        bare = "".join(kept).strip()
        return Value(text[start:end], start, end, _line(text, start), bare), at
    kind, opened = inside[-1]
    if kind == _QUOTE:
        raise UnreadableError(_line(text, opened), "a string is not closed")
    # A value may go on for many lines: a template that is open in it is nearer to what is wrong.
    templates = [place for what, place in inside if what == _TEMPLATE]
    raise UnreadableError(_line(text, [start, *templates][-1]), "a bracket is not closed")


def _string_step(text: str, at: int, inside: list[tuple[str, int]]) -> int:
    """One step in a string: over its text, past the quote that closes it, or into a
    template, which may hold strings of its own."""
    if found := _STRING_TEXT.match(text, at):
        return found.end()
    if text[at] == _QUOTE:
        inside.pop()
        return at + 1
    if text.startswith((_TEMPLATE, "%{"), at):
        inside.append((_TEMPLATE, at))
        return at + 2
    raise UnreadableError(_line(text, inside[-1][1]), "a string is not closed")


def _code_step(text: str, at: int, inside: list[tuple[str, int]]) -> int:
    """One step outside a string: past a quote or a bracket, or over a heredoc or a word."""
    if text[at] in '"([{':
        inside.append((text[at], at))
        return at + 1
    if text[at] in ")]}":
        inside.pop()
        return at + 1
    found = _CODE.match(text, at) or _HEREDOC.match(text, at)
    if found is None:
        raise UnreadableError(_line(text, at), "a heredoc or a comment is not closed")
    return found.end()


def _past(pattern: re.Pattern[str], text: str, at: int) -> int:
    """The place after what ``pattern`` finds at ``at``; ``at`` when it finds nothing."""
    found = pattern.match(text, at)
    return found.end() if found else at


def _line(text: str, at: int) -> int:
    return text.count("\n", 0, at) + 1
