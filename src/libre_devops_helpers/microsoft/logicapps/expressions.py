"""Workflow Definition Language expressions: read them, and say what Azure would refuse.

A string value in a definition is an expression when it starts with ``@`` (``@@`` writes a
literal ``@``), and holds one anywhere as ``@{...}`` (``@@{`` writes a literal ``@{``).
Azure refuses to save a workflow holding an expression it cannot read, or one calling a
function the language does not have; ``problems`` finds both offline, and a function
Microsoft has deprecated.

An expression is calls, text in single quotes (``''`` is a quote), numbers, ``true``,
``false`` and ``null``, then any indexing: ``body('Read')?['id']``, ``item().name``. The
functions are those of Microsoft's reference (``FUNCTIONS``), read in any case, as the
engine reads them. A Terraform template's unrendered ``${...}``, blanked to ``TOKEN_MARK``,
is taken as a value: what it renders to cannot be known.

Public API::

    from libre_devops_helpers.microsoft.logicapps import expressions

    node = expressions.parse("concat('a', body('Read')?['id'])")
    for problem in expressions.problems("Hello @{toUpper(triggerBody()?['title'])}"):
        print(problem.severity, problem.rule, problem.message)
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from libre_devops_helpers.core import util
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.microsoft.logicapps.document import TOKEN_MARK

# fmt: off
# Every function in Microsoft's reference of the language's functions
# (learn.microsoft.com/azure/logic-apps/expression-functions-reference).
FUNCTIONS = (
    "action", "actions", "add", "addDays", "addHours", "addMinutes", "addProperty",
    "addSeconds", "addToTime", "and", "array", "base64", "base64ToBinary", "base64ToJson",
    "base64ToString", "binary", "body", "bool", "chunk", "coalesce", "concat", "contains",
    "convertFromUtc", "convertTimeZone", "convertToUtc", "createArray", "dataUri",
    "dataUriToBinary", "dataUriToString", "dateDifference", "dayOfMonth", "dayOfWeek",
    "dayOfYear", "decimal", "decodeBase64", "decodeDataUri", "decodeUriComponent",
    "decodeXmlName", "decodeXmlValue", "div", "empty", "encodeBase64", "encodeUriComponent",
    "encodeXmlName", "encodeXmlValue", "endsWith", "equals", "first", "float",
    "formatDateTime", "formatNumber", "formatTimeSpan", "formDataMultiValues",
    "formDataValue", "getFutureTime", "getPastTime", "greater", "greaterOrEquals", "guid",
    "if", "indexOf", "int", "intersection", "isFloat", "isInt", "item", "items",
    "iterationIndexes", "join", "json", "last", "lastIndexOf", "length", "less",
    "lessOrEquals", "listCallbackUrl", "max", "mergeObjects", "min", "mod", "mul",
    "multipartBody", "not", "nthIndexOf", "or", "outputs", "parameters", "parse",
    "parseDateTime", "pow", "rand", "range", "removeProperty", "replace", "result",
    "reverse", "setProperty", "skip", "slice", "sort", "split", "startOfDay", "startOfHour",
    "startOfMonth", "startsWith", "string", "strongEquals", "sub", "substring",
    "subtractFromTime", "take", "ticks", "toLower", "toUpper", "trigger", "triggerBody",
    "triggerFormDataMultiValues", "triggerFormDataValue", "triggerMultipartBody",
    "triggerOutputs", "trim", "trimByteOrderMark", "union", "uriComponent",
    "uriComponentToBinary", "uriComponentToString", "uriHost", "uriPath", "uriPathAndQuery",
    "uriPort", "uriQuery", "uriScheme", "utcNow", "variables", "workflow", "xml", "xpath",
    # Shorthand for body() and outputs(), in the reference until it was rewritten, and
    # still in workflows the designer wrote then.
    "actionBody", "actionOutputs",
)
# fmt: on
# Deprecated, with the function the reference says to use instead.
DEPRECATED = {"decodeBase64": "base64ToString", "parse": "json"}

_KNOWN = {util.ascii_lower(name) for name in FUNCTIONS}
_KEYWORDS: dict[str, Any] = {"true": True, "false": False, "null": None}
_TOKEN = re.compile(
    r"(?P<string>'(?:[^']|'')*')"
    r"|(?P<number>-?(?:\d+(?:\.\d+)?|\.\d+))"
    r"|(?P<name>[A-Za-z_][A-Za-z0-9_]*)"
    r"|(?P<op>\?\[|\?\.|[(),\[\].])"
)


class ExpressionError(InputError):
    """An expression that cannot be read; ``position`` counts from 1 in its text, and is
    None when the fault is the whole of it."""

    def __init__(self, reason: str, position: int | None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.position = position


@dataclass(frozen=True)
class Literal:
    """Text, a number, true, false or null, as written in the expression."""

    value: Any


@dataclass(frozen=True)
class Call:
    """A function call, such as ``body('Read')``."""

    name: str
    arguments: tuple[Node, ...]


@dataclass(frozen=True)
class Index:
    """``base['key']`` or ``base.key``; with ``?`` (``safe``), null rather than an error
    when there is no such key."""

    base: Node
    key: Node
    safe: bool


Node = Literal | Call | Index


@dataclass(frozen=True)
class Problem:
    """What Azure would make of an expression: an ``error`` it refuses, or a ``warning``."""

    severity: str
    rule: str
    message: str


@dataclass(frozen=True)
class _Token:
    kind: str
    text: str
    position: int  # from 1, in the expression


def parse(text: str) -> Node:
    """The expression ``text`` (without its ``@`` or ``@{}``) as a tree; an
    ``ExpressionError`` saying where, when it cannot be read."""
    parser = _Parser(_tokens(text), len(text))
    node = parser.expression()
    if not parser.done:
        token = parser.tokens[parser.position]
        raise ExpressionError(f'"{token.text}" follows the end of it', token.position)
    return node


def _tokens(text: str) -> list[_Token]:
    tokens = []
    position = 0
    while True:
        while position < len(text) and text[position].isspace():
            position += 1
        if position == len(text):
            break
        found = _TOKEN.match(text, position)
        if found is None or found.lastgroup is None:
            raise ExpressionError(f'"{text[position]}" is not part of the language', position + 1)
        tokens.append(_Token(found.lastgroup, found.group(), position + 1))
        position = found.end()
    if not tokens:
        raise ExpressionError("it is empty", None)
    return tokens


class _Parser:
    """A recursive descent over the tokens: a call or a literal, then any indexing."""

    def __init__(self, tokens: list[_Token], length: int) -> None:
        self.tokens = tokens
        self.position = 0
        self.end = length + 1

    @property
    def done(self) -> bool:
        return self.position >= len(self.tokens)

    def peek(self) -> str | None:
        return None if self.done else self.tokens[self.position].text

    def take(self, wanted: str) -> _Token:
        """The next token, which must be one of ``wanted`` (said as the message says it)."""
        if self.done:
            raise ExpressionError(f"it ends where {wanted} is needed", self.end)
        token = self.tokens[self.position]
        self.position += 1
        return token

    def expect(self, text: str, wanted: str) -> None:
        token = self.take(wanted)
        if token.text != text:
            raise ExpressionError(f'{wanted} is needed, not "{token.text}"', token.position)

    def expression(self) -> Node:
        node = self._primary()
        while self.peek() in ("[", "?[", ".", "?."):
            operator = self.take("an index").text
            if operator in ("[", "?["):
                key = self.expression()
                self.expect("]", '"]"')
            else:
                name = self.take("a property name")
                if name.kind != "name":
                    raise ExpressionError(
                        f'a property name is needed after "{operator}", not "{name.text}"',
                        name.position,
                    )
                key = Literal(name.text)
            node = Index(node, key, operator.startswith("?"))
        return node

    def _primary(self) -> Node:
        token = self.take("a value")
        if token.kind == "string":
            return Literal(token.text[1:-1].replace("''", "'"))
        if token.kind == "number":
            text = token.text
            return Literal(float(text) if "." in text else int(text))
        if token.kind != "name":
            raise ExpressionError(f'a value is needed, not "{token.text}"', token.position)
        if self.peek() != "(":
            return self._bare_name(token)
        self.take('"("')
        arguments: list[Node] = []
        if self.peek() != ")":
            arguments.append(self.expression())
            while self.peek() == ",":
                self.take('","')
                arguments.append(self.expression())
        self.expect(")", '")" or ","')
        return Call(token.text, tuple(arguments))

    def _bare_name(self, token: _Token) -> Literal:
        """``true``, ``false``, ``null`` or a template's token: the only names that are
        values without brackets."""
        if token.text in _KEYWORDS:
            return Literal(_KEYWORDS[token.text])
        if TOKEN_MARK in token.text:
            return Literal(token.text)
        raise ExpressionError(
            f"{token.text} is not a value: a function is called with brackets, {token.text}(...)",
            token.position,
        )


def segments(text: str) -> list[tuple[bool, str]]:
    """``text`` in parts: ``(True, expression)`` or ``(False, literal text)``.

    ``@expression`` is one expression, ``@@`` at the start writes a literal ``@``, and
    ``@{...}`` holds one anywhere (``@@{`` writes a literal ``@{``). Text in quotes inside
    may hold braces. An ``@{`` never closed is an ``ExpressionError``.
    """
    if text.startswith("@@"):
        return [(False, text[1:])]
    if text.startswith("@") and not text.startswith("@{"):
        return [(True, text[1:])]
    parts: list[tuple[bool, str]] = []
    literal = ""
    position = 0
    while (start := text.find("@{", position)) >= 0:
        if start > 0 and text[start - 1] == "@":  # @@{ is a literal @{
            literal += text[position : start - 1] + "@{"
            position = start + 2
            continue
        literal += text[position:start]
        if literal:
            parts.append((False, literal))
            literal = ""
        end = _closing_brace(text, start + 2)
        parts.append((True, text[start + 2 : end]))
        position = end + 1
    literal += text[position:]
    if literal:
        parts.append((False, literal))
    return parts


def _closing_brace(text: str, position: int) -> int:
    """Where the ``}`` closing an ``@{`` is: the first outside text in quotes. The language
    has no braces of its own, so one before it is a fault ``parse`` names."""
    quoted = False
    for index in range(position, len(text)):
        char = text[index]
        if char == "'":
            quoted = not quoted  # '' inside text closes and reopens it: still quoted
        elif not quoted and char == "}":
            return index
    raise ExpressionError("its @{ is never closed with }", position - 1)


def calls_in(node: Node) -> Iterator[Call]:
    """Every function call in the tree, outermost first."""
    if isinstance(node, Call):
        yield node
        for argument in node.arguments:
            yield from calls_in(argument)
    elif isinstance(node, Index):
        yield from calls_in(node.base)
        yield from calls_in(node.key)


def is_expression(text: str) -> bool:
    """Whether ``text``, a string value in a definition, holds an expression."""
    return (text.startswith("@") and not text.startswith("@@")) or "@{" in text


def problems(text: str) -> list[Problem]:
    """What Azure would refuse in the expressions a string value holds: one it cannot
    read, a function the language does not have (naming the one meant); and warn of a
    deprecated function. A value holding a template's token that cannot be read is passed
    over: what the token renders to may make it whole."""
    try:
        parts = segments(text)
    except ExpressionError as exc:
        return [] if TOKEN_MARK in text else [_unreadable(text, 0, exc)]
    whole = text.startswith("@") and not text.startswith(("@{", "@@"))
    found: list[Problem] = []
    for is_one, part in parts:
        if is_one:
            shown, offset = (f"@{part}", 1) if whole else (f"@{{{part}}}", 2)
            found += _expression_problems(part, shown, offset)
    return found


def _expression_problems(expression: str, shown: str, offset: int) -> list[Problem]:
    try:
        node = parse(expression)
    except ExpressionError as exc:
        return [] if TOKEN_MARK in expression else [_unreadable(shown, offset, exc)]
    found = []
    for call in calls_in(node):
        found += _call_problems(call)
    return found


def _call_problems(call: Call) -> list[Problem]:
    problem = function_problem(call.name)
    return [] if problem is None else [problem]


def function_problem(name: str) -> Problem | None:
    """What Azure would make of a call to function ``name``: an error when the language
    has no such function (naming the one meant), a warning when it is deprecated, and
    None otherwise, or when a template's token names it."""
    lowered = util.ascii_lower(name)
    if lowered not in _KNOWN:
        if TOKEN_MARK in name:
            return None
        message = f"{name}() is not a function the workflow definition language has"
        meant = util.closest(name, FUNCTIONS)
        if meant:
            message += f": did you mean {meant}()?"
        return Problem("error", "expression-unknown-function", message)
    for deprecated, instead in DEPRECATED.items():
        if util.ascii_lower(deprecated) == lowered:
            message = f"{name}() is deprecated: use {instead}() instead"
            return Problem("warning", "expression-deprecated", message)
    return None


def _unreadable(shown: str, offset: int, error: ExpressionError) -> Problem:
    """An expression that cannot be read, as written (``shown``, the expression starting
    ``offset`` characters into it), and where: a long one is shown around the fault."""
    if error.position is None:
        return Problem("error", "expression-syntax", f"cannot read {shown}: {error.reason}")
    position = error.position + offset
    message = f"cannot read {_around(shown, position)}: {error.reason} (character {position})"
    return Problem("error", "expression-syntax", message)


def _around(shown: str, position: int) -> str:
    """``shown`` if it is short; else the 60 characters around ``position``, marked as
    part of more with ``...``."""
    if len(shown) <= 60:
        return shown
    start = max(0, position - 40)
    end = min(len(shown), start + 60)
    before = "..." if start > 0 else ""
    after = "..." if end < len(shown) else ""
    return before + shown[start:end] + after
