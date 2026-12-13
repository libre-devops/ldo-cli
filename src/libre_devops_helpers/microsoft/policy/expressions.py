"""Azure Resource Manager template expressions, as an Azure Policy rule uses them.

A string is an expression when it starts with ``[`` and ends with ``]``; one that starts
``[[`` is text, less its first ``[``. An expression is a function call, text in single
quotes (``''`` is a quote), a whole or decimal number, or ``true``, ``false`` and ``null``,
then any property (``.name``) or index (``[0]``, ``['name']``) of what it gives. Function
names are read in any case, as Azure reads them.

The functions are the template functions a policy rule may call (Microsoft's list leaves out
``reference``, ``resourceId``, ``variables``, ``list*`` and a few more, which are refused by
name) and the policy's own: ``field``, ``current``, ``parameters``, ``requestContext``,
``policy``, ``ipRangeContains``, ``addDays`` and ``utcNow``. What the rule reads from outside
itself (its parameters, the resource's fields, the members a ``count`` is on, the time) comes
from a ``Scope``.

A function Azure cannot evaluate (a property an object lacks, ``int('ten')``) raises
``TemplateFailure``: Azure fails the evaluation, which denies a request. A function ldo
cannot evaluate, because Azure's workings are not published (``uniqueString``, ``guid``),
raises ``InputError`` saying so.

Public API::

    from libre_devops_helpers.microsoft.policy import expressions

    node = expressions.parse("concat('tags[', parameters('tagName'), ']')")
    value = expressions.evaluate_text("[parameters('effect')]", scope)
"""

from __future__ import annotations

import base64
import ipaddress
import json
import re
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

from libre_devops_helpers.core.errors import InputError

# Functions of templates that a policy rule may not call, from Microsoft's list.
NOT_IN_POLICY = frozenset(
    {
        "copyindex",
        "datetimeadd",
        "datetimefromepoch",
        "datetimetoepoch",
        "deployment",
        "environment",
        "extensionresourceid",
        "lambda",
        "listaccountsas",
        "listkeys",
        "listsecrets",
        "managementgroup",
        "newguid",
        "pickzones",
        "providers",
        "reference",
        "resourceid",
        "subscriptionresourceid",
        "tenantresourceid",
        "tenant",
        "variables",
        # These take a lambda, which a policy rule cannot write.
        "filter",
        "groupby",
        "map",
        "mapvalues",
        "reduce",
        "sort",
        "toobject",
    }
)
# Functions whose workings Azure does not publish, so what Azure would give is not known.
NOT_KNOWN = frozenset({"guid", "uniquestring"})

_TOKEN = re.compile(
    r"\s*(?:(?P<string>'(?:[^']|'')*')"
    r"|(?P<number>-?\d+(?:\.\d+)?)"
    r"|(?P<name>[A-Za-z_][A-Za-z0-9_]*)"
    r"|(?P<op>[(),\[\].]))"
)
_KEYWORDS: dict[str, Any] = {"true": True, "false": False, "null": None}
# The layout utcNow() and addDays() give: seven decimals of a second, in UTC.
_POLICY_TIME = "%Y-%m-%dT%H:%M:%S.{fraction}Z"


class ExpressionError(InputError):
    """An expression that cannot be read: ``position`` counts from 1 in its text."""

    def __init__(self, message: str, *, text: str, position: int) -> None:
        super().__init__(
            f"{message}, at character {position} of [{text}]",
            hint="an expression is calls, 'text', numbers and true, false or null, "
            "with .property or [index] after any of them",
        )
        self.position = position


class TemplateFailure(InputError):
    """A function Azure cannot evaluate with what it was given. Azure fails the evaluation,
    and a failed evaluation denies a request."""


@dataclass(frozen=True)
class Literal:
    """Text, a number, true, false or null."""

    value: Any


@dataclass(frozen=True)
class Call:
    """A function, by the name it was written with, and its arguments."""

    name: str
    arguments: tuple[Node, ...]


@dataclass(frozen=True)
class Member:
    """``.name`` or ``[index]`` on what ``base`` gives."""

    base: Node
    key: Node


Node = Literal | Call | Member


class Scope(Protocol):
    """What an expression reads from outside itself."""

    def parameter(self, name: str) -> Any:
        """The value of the parameter ``name``."""

    def field(self, name: str) -> Any:
        """``field(name)``: the field's value, as Azure's field() gives it."""

    def current(self, name: str | None) -> Any:
        """``current(name)``: the member of a count being evaluated."""

    def now(self) -> datetime:
        """The time utcNow() gives."""

    def request_context(self) -> dict[str, Any]:
        """``requestContext()``: what is known of the request."""

    def policy(self) -> dict[str, Any]:
        """``policy()``: the assignment and definition being evaluated."""

    def resource_group(self) -> dict[str, Any]:
        """``resourceGroup()``: the resource's resource group."""

    def subscription(self) -> dict[str, Any]:
        """``subscription()``: the resource's subscription."""


def is_expression(value: object) -> bool:
    """Whether ``value`` is a string holding an expression, not text."""
    return (
        isinstance(value, str)
        and value.startswith("[")
        and value.endswith("]")
        and not value.startswith("[[")
    )


def literal_text(value: str) -> str:
    """Text as Azure reads it: ``[[`` at the start stands for ``[``."""
    return value[1:] if value.startswith("[[") else value


def parse(text: str) -> Node:
    """The expression ``text`` (without its brackets) as a tree. Raises ``ExpressionError``."""
    return _Parser(text).whole()


def evaluate_text(value: Any, scope: Scope) -> Any:
    """``value`` as Azure reads it: an expression's result, text with ``[[`` read, or
    ``value`` itself when it is not text."""
    if is_expression(value):
        return evaluate(parse(value[1:-1]), scope)
    if isinstance(value, str):
        return literal_text(value)
    return value


def evaluate(node: Node, scope: Scope) -> Any:
    """What ``node`` gives, with ``scope`` for what it reads from outside itself."""
    if isinstance(node, Literal):
        return node.value
    if isinstance(node, Member):
        return member(evaluate(node.base, scope), evaluate(node.key, scope))
    return _call(node, scope)


def calls_in(node: Node) -> list[Call]:
    """Every call in ``node``, outermost first."""
    found: list[Call] = []
    if isinstance(node, Call):
        found.append(node)
        for argument in node.arguments:
            found.extend(calls_in(argument))
    elif isinstance(node, Member):
        found.extend(calls_in(node.base))
        found.extend(calls_in(node.key))
    return found


def member(base: Any, key: Any) -> Any:
    """``base.key`` or ``base[key]``, with property names in any case, as Azure reads them."""
    if isinstance(base, Mapping) and isinstance(key, str):
        found = lookup(base, key)
        if found is MISSING:
            raise TemplateFailure(f"the object has no property {key!r}")
        return found
    if isinstance(base, list) and isinstance(key, int) and not isinstance(key, bool):
        if not 0 <= key < len(base):
            raise TemplateFailure(f"index {key} is outside an array of {len(base)}")
        return base[key]
    raise TemplateFailure(f"{kind(base)} has no {kind(key)} index {key!r}")


MISSING = object()


def lookup(mapping: Mapping[str, Any], key: str) -> Any:
    """``mapping[key]``, with ``key`` in any case, or ``MISSING``."""
    if key in mapping:
        return mapping[key]
    folded = key.casefold()
    for name, value in mapping.items():
        if name.casefold() == folded:
            return value
    return MISSING


def has(mapping: Mapping[str, Any], key: str) -> bool:
    """Whether ``mapping`` has ``key``, in any case."""
    return lookup(mapping, key) is not MISSING


def kind(value: Any) -> str:
    """What sort of value ``value`` is, in Azure's words."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "a boolean"
    if isinstance(value, int | float):
        return "a number"
    if isinstance(value, str):
        return "a string"
    if isinstance(value, list):
        return "an array"
    return "an object"


def as_text(value: Any) -> str:
    """``value`` as template functions turn it into text."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "True" if value else "False"
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    if isinstance(value, str | int | float):
        return str(value)
    return json.dumps(value, separators=(",", ":"))


def policy_time(moment: datetime) -> str:
    """``moment`` as utcNow() writes it: yyyy-MM-ddTHH:mm:ss.fffffffZ."""
    utc = moment.astimezone(UTC)
    return utc.strftime(_POLICY_TIME.format(fraction=f"{utc.microsecond:06d}0"))


def parse_time(text: Any) -> datetime:
    """An ISO 8601 date and time, up to seven decimals of a second; UTC when it has no zone."""
    if not isinstance(text, str):
        raise TemplateFailure(f"{kind(text)} is not a date and time")
    trimmed = re.sub(r"(\.\d{6})\d+", r"\1", text.strip()).replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(trimmed)
    except ValueError as error:
        raise TemplateFailure(f"{text!r} is not an ISO 8601 date and time") from error
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


# Parsing ------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Token:
    kind: str
    text: str
    position: int


class _Parser:
    def __init__(self, text: str) -> None:
        self.text = text
        self.tokens = _tokens(text)
        self.at = 0

    def whole(self) -> Node:
        if not self.tokens:
            raise ExpressionError("the expression is empty", text=self.text, position=1)
        node = self.expression()
        if self.at < len(self.tokens):
            token = self.tokens[self.at]
            raise ExpressionError(
                f"{token.text!r} follows a complete expression",
                text=self.text,
                position=token.position,
            )
        return node

    def expression(self) -> Node:
        node = self.primary()
        while self.peek(".", "["):
            token = self.take()
            if token.text == ".":
                name = self.expect("name", "a property name after '.'")
                node = Member(node, Literal(name.text))
            else:
                key = self.expression()
                self.expect_op("]")
                node = Member(node, key)
        return node

    def primary(self) -> Node:
        token = self.take()
        if token.kind == "string":
            return Literal(token.text[1:-1].replace("''", "'"))
        if token.kind == "number":
            return Literal(float(token.text) if "." in token.text else int(token.text))
        if token.kind == "name" and self.peek("("):
            return self.call(token)
        if token.kind == "name" and token.text.lower() in _KEYWORDS:
            return Literal(_KEYWORDS[token.text.lower()])
        raise ExpressionError(
            f"{token.text!r} cannot start a value", text=self.text, position=token.position
        )

    def call(self, name: _Token) -> Node:
        self.take()
        arguments: list[Node] = []
        if not self.peek(")"):
            arguments.append(self.expression())
            while self.peek(","):
                self.take()
                arguments.append(self.expression())
        self.expect_op(")")
        return Call(name.text, tuple(arguments))

    def peek(self, *ops: str) -> bool:
        if self.at >= len(self.tokens):
            return False
        token = self.tokens[self.at]
        return token.kind == "op" and token.text in ops

    def take(self) -> _Token:
        if self.at >= len(self.tokens):
            raise ExpressionError(
                "the expression ends early", text=self.text, position=len(self.text) + 1
            )
        token = self.tokens[self.at]
        self.at += 1
        return token

    def expect(self, kind_: str, what: str) -> _Token:
        token = self.take()
        if token.kind != kind_:
            raise ExpressionError(
                f"{what} was expected, not {token.text!r}", text=self.text, position=token.position
            )
        return token

    def expect_op(self, op: str) -> None:
        token = self.take()
        if token.kind != "op" or token.text != op:
            raise ExpressionError(
                f"{op!r} was expected, not {token.text!r}", text=self.text, position=token.position
            )


def _tokens(text: str) -> list[_Token]:
    tokens: list[_Token] = []
    position = 0
    while position < len(text):
        if text[position:].strip() == "":
            break
        found = _TOKEN.match(text, position)
        if found is None or found.lastgroup is None:
            start = len(text) - len(text[position:].lstrip())
            shown = text[start : start + 10]
            raise ExpressionError(f"{shown!r} cannot be read", text=text, position=start + 1)
        start = found.start(found.lastgroup)
        tokens.append(_Token(found.lastgroup, found.group(found.lastgroup), start + 1))
        position = found.end()
    return tokens


# Calling ------------------------------------------------------------------------------


def _call(node: Call, scope: Scope) -> Any:
    name = node.name.lower()
    if name == "if":
        return _lazy_if(node, scope)
    if name in NOT_IN_POLICY or name.startswith("list"):
        raise InputError(
            f"{node.name}() is a template function a policy rule cannot call",
            hint="Microsoft's list of the functions a rule may use is in "
            "learn.microsoft.com/azure/governance/policy/concepts/definition-structure-policy-rule",
        )
    if name in NOT_KNOWN:
        raise InputError(
            f"{node.name}() cannot be evaluated offline: Azure does not publish how it works",
            hint="compare with what it gives in a deployment, or test without it",
        )
    values = [evaluate(argument, scope) for argument in node.arguments]
    if name in _SCOPED:
        return _SCOPED[name](scope, *values)
    function = _FUNCTIONS.get(name)
    if function is None:
        raise InputError(
            f"{node.name}() is not a function a policy rule can call",
            hint="check the spelling against the template functions reference",
        )
    try:
        return function(*values)
    except TypeError as error:
        raise TemplateFailure(f"{node.name}() was given {_shapes(values)}: {error}") from error


def _lazy_if(node: Call, scope: Scope) -> Any:
    # Only the branch chosen is evaluated, which is how a rule guards a function that
    # would fail (Microsoft's advice for substring on a short name).
    if len(node.arguments) != 3:
        raise TemplateFailure(f"if() takes 3 arguments, not {len(node.arguments)}")
    condition = evaluate(node.arguments[0], scope)
    if not isinstance(condition, bool):
        raise TemplateFailure(f"if() needs a boolean condition, not {kind(condition)}")
    return evaluate(node.arguments[1] if condition else node.arguments[2], scope)


def _shapes(values: Sequence[Any]) -> str:
    return ", ".join(kind(value) for value in values) or "nothing"


def _text_argument(name: str, value: Any) -> str:
    if not isinstance(value, str):
        raise TemplateFailure(f"{name}() needs a string, not {kind(value)}")
    return value


def _whole(name: str, value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TemplateFailure(f"{name}() needs a whole number, not {kind(value)}")
    return value


# Strings and arrays ---------------------------------------------------------------


def _concat(*values: Any) -> Any:
    if values and all(isinstance(value, list) for value in values):
        joined: list[Any] = []
        for value in values:
            joined.extend(value)
        return joined
    return "".join(as_text(value) for value in values)


def _contains(container: Any, item: Any) -> bool:
    if isinstance(container, str):
        # Microsoft's reference: a string's contains is case-sensitive.
        return as_text(item) in container
    if isinstance(container, list):
        return item in container
    if isinstance(container, Mapping):
        return isinstance(item, str) and has(container, item)
    raise TemplateFailure(f"contains() needs a string, array or object, not {kind(container)}")


def _empty(value: Any) -> bool:
    if value is None:
        return True
    if isinstance(value, str | list | Mapping):
        return len(value) == 0
    raise TemplateFailure(f"empty() needs a string, array or object, not {kind(value)}")


def _length(value: Any) -> int:
    if isinstance(value, str | list | Mapping):
        return len(value)
    raise TemplateFailure(f"length() needs a string, array or object, not {kind(value)}")


def _first(value: Any) -> Any:
    if isinstance(value, str):
        return value[:1]
    if isinstance(value, list):
        return value[0] if value else None
    raise TemplateFailure(f"first() needs a string or array, not {kind(value)}")


def _last(value: Any) -> Any:
    if isinstance(value, str):
        return value[-1:]
    if isinstance(value, list):
        return value[-1] if value else None
    raise TemplateFailure(f"last() needs a string or array, not {kind(value)}")


def _skip(value: Any, count: Any) -> Any:
    number = max(_whole("skip", count), 0)
    if isinstance(value, str | list):
        return value[number:]
    raise TemplateFailure(f"skip() needs a string or array, not {kind(value)}")


def _take(value: Any, count: Any) -> Any:
    number = max(_whole("take", count), 0)
    if isinstance(value, str | list):
        return value[:number]
    raise TemplateFailure(f"take() needs a string or array, not {kind(value)}")


def _split(text: Any, delimiter: Any) -> list[str]:
    source = _text_argument("split", text)
    delimiters = delimiter if isinstance(delimiter, list) else [delimiter]
    if not delimiters or not all(isinstance(item, str) and item for item in delimiters):
        raise TemplateFailure("split() needs a delimiter, or an array of them")
    pattern = "|".join(re.escape(item) for item in delimiters)
    return re.split(pattern, source)


def _index_of(text: Any, value: Any) -> int:
    # Microsoft's reference: indexOf on strings is case-insensitive.
    if isinstance(text, list):
        return text.index(value) if value in text else -1
    return _text_argument("indexOf", text).casefold().find(as_text(value).casefold())


def _last_index_of(text: Any, value: Any) -> int:
    if isinstance(text, list):
        found = [number for number, item in enumerate(text) if item == value]
        return found[-1] if found else -1
    return _text_argument("lastIndexOf", text).casefold().rfind(as_text(value).casefold())


def _starts_with(text: Any, value: Any) -> bool:
    return _text_argument("startsWith", text).casefold().startswith(as_text(value).casefold())


def _ends_with(text: Any, value: Any) -> bool:
    return _text_argument("endsWith", text).casefold().endswith(as_text(value).casefold())


def _substring(text: Any, start: Any, length: Any = None) -> str:
    source = _text_argument("substring", text)
    begin = _whole("substring", start)
    end = len(source) if length is None else begin + _whole("substring", length)
    if begin < 0 or end > len(source) or end < begin:
        raise TemplateFailure(
            f"substring() reaches past the end of {source!r} ({len(source)} characters)"
        )
    return source[begin:end]


def _replace(text: Any, old: Any, new: Any) -> str:
    return _text_argument("replace", text).replace(as_text(old), as_text(new))


def _pad_left(value: Any, total: Any, pad: Any = " ") -> str:
    character = _text_argument("padLeft", pad)
    if len(character) != 1:
        raise TemplateFailure("padLeft() pads with one character")
    return as_text(value).rjust(_whole("padLeft", total), character)


def _format(template: Any, *values: Any) -> str:
    def replace(found: re.Match[str]) -> str:
        number = int(found.group(1))
        if found.group(2):
            raise InputError(
                f"format() with {found.group(0)} cannot be evaluated offline",
                hint="plain {0}, {1} ... placeholders are read offline",
            )
        if number >= len(values):
            raise TemplateFailure(f"format() has no value for {{{number}}}")
        return as_text(values[number])

    return re.sub(r"\{(\d+)(:[^}]*)?\}", replace, _text_argument("format", template))


def _join(values: Any, separator: Any) -> str:
    if not isinstance(values, list):
        raise TemplateFailure(f"join() needs an array, not {kind(values)}")
    return _text_argument("join", separator).join(as_text(value) for value in values)


def _string(value: Any) -> str:
    return as_text(value)


def _union(*values: Any) -> Any:
    if values and all(isinstance(value, Mapping) for value in values):
        merged: dict[str, Any] = {}
        for value in values:
            merged.update(value)
        return merged
    if values and all(isinstance(value, list) for value in values):
        joined: list[Any] = []
        for value in values:
            joined.extend(item for item in value if item not in joined)
        return joined
    raise TemplateFailure("union() needs arrays, or objects, all of one kind")


def _intersection(first: Any, *others: Any) -> Any:
    if isinstance(first, Mapping) and all(isinstance(value, Mapping) for value in others):
        return {
            key: value
            for key, value in first.items()
            if all(lookup(other, key) == value for other in others)
        }
    if isinstance(first, list) and all(isinstance(value, list) for value in others):
        kept: list[Any] = []
        for item in first:
            if all(item in other for other in others) and item not in kept:
                kept.append(item)
        return kept
    raise TemplateFailure("intersection() needs arrays, or objects, all of one kind")


def _flatten(values: Any) -> list[Any]:
    if not isinstance(values, list):
        raise TemplateFailure(f"flatten() needs an array, not {kind(values)}")
    flat: list[Any] = []
    for value in values:
        flat.extend(value if isinstance(value, list) else [value])
    return flat


def _range(start: Any, count: Any) -> list[int]:
    begin = _whole("range", start)
    return list(range(begin, begin + max(_whole("range", count), 0)))


def _create_object(*values: Any) -> dict[str, Any]:
    if len(values) % 2:
        raise TemplateFailure("createObject() takes names and values in pairs")
    pairs = zip(values[0::2], values[1::2], strict=True)
    return {_text_argument("createObject", name): value for name, value in pairs}


def _array(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


def _try_get(value: Any, *keys: Any) -> Any:
    found = value
    for key in keys:
        if isinstance(found, Mapping) and isinstance(key, str):
            found = lookup(found, key)
            if found is MISSING:
                return None
        elif isinstance(found, list) and isinstance(key, int) and 0 <= key < len(found):
            found = found[key]
        else:
            return None
    return found


def _object_keys(value: Any) -> list[str]:
    if not isinstance(value, Mapping):
        raise TemplateFailure(f"objectKeys() needs an object, not {kind(value)}")
    return list(value)


def _json(text: Any) -> Any:
    try:
        return json.loads(_text_argument("json", text))
    except ValueError as error:
        raise TemplateFailure(f"json() was given text that is not JSON: {text!r}") from error


# Numbers, logic and comparison ------------------------------------------------------


def _number(name: str, value: Any) -> int | float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise TemplateFailure(f"{name}() needs numbers, not {kind(value)}")
    return value


def _div(first: Any, second: Any) -> int | float:
    divisor = _number("div", second)
    if divisor == 0:
        raise TemplateFailure("div() cannot divide by zero")
    dividend = _number("div", first)
    if isinstance(dividend, int) and isinstance(divisor, int):
        return int(dividend / divisor)
    return dividend / divisor


def _mod(first: Any, second: Any) -> int:
    divisor = _whole("mod", second)
    if divisor == 0:
        raise TemplateFailure("mod() cannot divide by zero")
    dividend = _whole("mod", first)
    return dividend - divisor * int(dividend / divisor)


def _extreme(name: str, pick: Callable[[list[Any]], Any]) -> Callable[..., Any]:
    def function(*values: Any) -> Any:
        items = values[0] if len(values) == 1 and isinstance(values[0], list) else list(values)
        if not items:
            raise TemplateFailure(f"{name}() needs at least one number")
        return pick([_number(name, item) for item in items])

    return function


def _int(value: Any) -> int:
    if isinstance(value, bool):
        raise TemplateFailure("int() cannot read a boolean")
    if isinstance(value, int | float):
        return int(value)
    try:
        return int(_text_argument("int", value).strip())
    except ValueError as error:
        raise TemplateFailure(f"int() cannot read {value!r} as a whole number") from error


def _float(value: Any) -> float:
    if isinstance(value, bool):
        raise TemplateFailure("float() cannot read a boolean")
    if isinstance(value, int | float):
        return float(value)
    try:
        return float(_text_argument("float", value))
    except ValueError as error:
        raise TemplateFailure(f"float() cannot read {value!r} as a number") from error


def _bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value != 0
    text = as_text(value).strip().lower()
    if text in ("true", "false"):
        return text == "true"
    raise TemplateFailure(f"bool() cannot read {value!r} as true or false")


def _boolean(name: str, value: Any) -> bool:
    if not isinstance(value, bool):
        raise TemplateFailure(f"{name}() needs booleans, not {kind(value)}")
    return value


def _and(*values: Any) -> bool:
    return all([_boolean("and", value) for value in values])


def _or(*values: Any) -> bool:
    return any([_boolean("or", value) for value in values])


def _not(value: Any) -> bool:
    return not _boolean("not", value)


def _coalesce(*values: Any) -> Any:
    return next((value for value in values if value is not None), None)


def _ordered(name: str, first: Any, second: Any) -> tuple[Any, Any]:
    numbers = all(
        isinstance(value, int | float) and not isinstance(value, bool) for value in (first, second)
    )
    if numbers or (isinstance(first, str) and isinstance(second, str)):
        return first, second
    raise TemplateFailure(
        f"{name}() compares two numbers or two strings, not {_shapes([first, second])}"
    )


def _less(first: Any, second: Any) -> bool:
    left, right = _ordered("less", first, second)
    return bool(left < right)


def _less_or_equals(first: Any, second: Any) -> bool:
    left, right = _ordered("lessOrEquals", first, second)
    return bool(left <= right)


def _greater(first: Any, second: Any) -> bool:
    left, right = _ordered("greater", first, second)
    return bool(left > right)


def _greater_or_equals(first: Any, second: Any) -> bool:
    left, right = _ordered("greaterOrEquals", first, second)
    return bool(left >= right)


def _equals(first: Any, second: Any) -> bool:
    return bool(first == second)


# Encodings, dates and addresses -------------------------------------------------------


def _base64(value: Any) -> str:
    return base64.b64encode(_text_argument("base64", value).encode()).decode()


def _base64_to_string(value: Any) -> str:
    try:
        return base64.b64decode(_text_argument("base64ToString", value), validate=True).decode()
    except ValueError as error:
        raise TemplateFailure(f"base64ToString() cannot decode {value!r}") from error


def _base64_to_json(value: Any) -> Any:
    return _json(_base64_to_string(value))


def _uri_component(value: Any) -> str:
    return urllib.parse.quote(_text_argument("uriComponent", value), safe="")


def _uri_component_to_string(value: Any) -> str:
    return urllib.parse.unquote(_text_argument("uriComponentToString", value))


def _uri(base: Any, relative: Any) -> str:
    return urllib.parse.urljoin(_text_argument("uri", base), _text_argument("uri", relative))


def _add_days(moment: Any, days: Any) -> str:
    return policy_time(parse_time(moment) + timedelta(days=_whole("addDays", days)))


def _ip_span(text: Any) -> tuple[int, int, int]:
    """The IP version and the first and last address, as numbers, of a single address, a
    CIDR range or a start-end range."""
    written = _text_argument("ipRangeContains", text).strip()
    if not written:
        raise TemplateFailure("ipRangeContains() was given an empty range")
    unreadable = f"ipRangeContains() cannot read {written!r} as an address range"
    try:
        if "-" in written:
            first, last = (ipaddress.ip_address(part.strip()) for part in written.split("-", 1))
        else:
            network = ipaddress.ip_network(written, strict=False)
            first, last = network[0], network[-1]
    except ValueError as error:
        raise TemplateFailure(unreadable) from error
    if first.version != last.version or int(first) > int(last):
        raise TemplateFailure(unreadable)
    return first.version, int(first), int(last)


def _ip_range_contains(range_: Any, target: Any) -> bool:
    outer_version, outer_first, outer_last = _ip_span(range_)
    inner_version, inner_first, inner_last = _ip_span(target)
    if outer_version != inner_version:
        raise TemplateFailure("ipRangeContains() cannot compare IPv4 with IPv6")
    return outer_first <= inner_first and inner_last <= outer_last


# Functions that read the scope --------------------------------------------------------


def _utc_now(scope: Scope, *layout: Any) -> str:
    if layout:
        return _dotnet_time(scope.now(), _text_argument("utcNow", layout[0]))
    return policy_time(scope.now())


def _dotnet_time(moment: datetime, layout: str) -> str:
    standard = {"u": "%Y-%m-%d %H:%M:%SZ", "d": "%m/%d/%Y", "o": None}
    if layout in standard:
        chosen = standard[layout]
        return policy_time(moment) if chosen is None else moment.astimezone(UTC).strftime(chosen)
    parts = {"yyyy": "%Y", "MM": "%m", "dd": "%d", "HH": "%H", "mm": "%M", "ss": "%S"}
    pieces: list[str] = []
    # A run of one letter is one part of the layout (dddd, a day's name, is not dd twice).
    for found in re.finditer(r"([A-Za-z])\1*|[^A-Za-z]+", layout):
        text = found.group(0)
        if not text[0].isalpha():
            pieces.append(text.replace("%", "%%"))
        elif text in parts:
            pieces.append(parts[text])
        else:
            raise InputError(
                f"utcNow({layout!r}) cannot be evaluated offline",
                hint="utcNow() is read offline with no layout, 'u', 'd', 'o', or one made of "
                "yyyy, MM, dd, HH, mm and ss",
            )
    return moment.astimezone(UTC).strftime("".join(pieces))


def _parameters(scope: Scope, name: Any) -> Any:
    return scope.parameter(_text_argument("parameters", name))


def _field(scope: Scope, name: Any) -> Any:
    return scope.field(_text_argument("field", name))


def _current(scope: Scope, *name: Any) -> Any:
    return scope.current(_text_argument("current", name[0]) if name else None)


def _request_context(scope: Scope) -> dict[str, Any]:
    return scope.request_context()


def _policy(scope: Scope) -> dict[str, Any]:
    return scope.policy()


def _resource_group(scope: Scope) -> dict[str, Any]:
    return scope.resource_group()


def _subscription(scope: Scope) -> dict[str, Any]:
    return scope.subscription()


_SCOPED: dict[str, Callable[..., Any]] = {
    "addDays".lower(): lambda scope, *values: _add_days(*values),
    "current": _current,
    "field": _field,
    "parameters": _parameters,
    "policy": _policy,
    "requestcontext": _request_context,
    "resourcegroup": _resource_group,
    "subscription": _subscription,
    "utcnow": _utc_now,
}

_FUNCTIONS: dict[str, Callable[..., Any]] = {
    "add": lambda first, second: _number("add", first) + _number("add", second),
    "and": _and,
    "array": _array,
    "base64": _base64,
    "base64tojson": _base64_to_json,
    "base64tostring": _base64_to_string,
    "bool": _bool,
    "coalesce": _coalesce,
    "concat": _concat,
    "contains": _contains,
    "createarray": lambda *values: list(values),
    "createobject": _create_object,
    "div": _div,
    "empty": _empty,
    "endswith": _ends_with,
    "equals": _equals,
    "false": lambda: False,
    "first": _first,
    "flatten": _flatten,
    "float": _float,
    "format": _format,
    "greater": _greater,
    "greaterorequals": _greater_or_equals,
    "indexof": _index_of,
    "int": _int,
    "intersection": _intersection,
    "iprangecontains": _ip_range_contains,
    "join": _join,
    "json": _json,
    "last": _last,
    "lastindexof": _last_index_of,
    "length": _length,
    "less": _less,
    "lessorequals": _less_or_equals,
    "max": _extreme("max", max),
    "min": _extreme("min", min),
    "mod": _mod,
    "mul": lambda first, second: _number("mul", first) * _number("mul", second),
    "not": _not,
    "null": lambda: None,
    "objectkeys": _object_keys,
    "or": _or,
    "padleft": _pad_left,
    "range": _range,
    "replace": _replace,
    "skip": _skip,
    "split": _split,
    "startswith": _starts_with,
    "string": _string,
    "sub": lambda first, second: _number("sub", first) - _number("sub", second),
    "substring": _substring,
    "take": _take,
    "tolower": lambda value: _text_argument("toLower", value).lower(),
    "toupper": lambda value: _text_argument("toUpper", value).upper(),
    "trim": lambda value: _text_argument("trim", value).strip(),
    "true": lambda: True,
    "tryget": _try_get,
    "union": _union,
    "uri": _uri,
    "uricomponent": _uri_component,
    "uricomponenttostring": _uri_component_to_string,
}

# Every function a rule may call, in lower case, for checks that look before evaluating.
KNOWN_FUNCTIONS = frozenset({"if", *_FUNCTIONS, *_SCOPED})
