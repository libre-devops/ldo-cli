"""Field paths: one way to name values inside JSON or YAML, for the ``get`` commands.

``alert.severity`` names a key inside a key, and a leading dot is allowed (``.query``), as
jq writes it. ``alert.mitre[0]`` is an item of a list, counted from 0, and ``items[-1]`` the
last. ``alert.mitre[].tactic`` is the tactic of every item; ``[]`` on an object takes every
value. A key a plain name cannot spell goes in brackets and quotes: ``["@odata.context"]``,
``['display name']``. A path of ``.`` alone is the whole document.

Public API::

    from libre_devops_helpers.core import field_paths

    steps = field_paths.parse("alert.mitre[].tactic")
    for match in field_paths.resolve(document, steps):
        print(match.path, match.value)
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from libre_devops_helpers.core.errors import InputError, NotFoundError

SYNTAX = (
    "write a path as alert.severity, items[0], items[-1] (the last), items[].name (every "
    'item), or ["key.with.dots"] for a key a plain name cannot spell; . is the whole document'
)

_PART = re.compile(
    r"""
    (?P<dot>\.)?(?P<name>[^.\[\]\s"']+)
    |\[(?P<index>-?[0-9]+)\]
    |\[(?P<every>)\]
    |\["(?P<double>(?:[^"\\]|\\.)*)"\]
    |\['(?P<single>(?:[^'\\]|\\.)*)'\]
    """,
    re.VERBOSE | re.DOTALL,
)
# A key written plainly in a path: anything else goes in brackets and quotes.
_PLAIN_KEY = re.compile(r"[^.\[\]\s\"']+")
# How many of an object's keys a hint names before it stops.
_KEYS_SHOWN = 20


@dataclass(frozen=True)
class Step:
    """One step of a path: a ``key``, an item by ``index``, or (neither) every item."""

    key: str | None = None
    index: int | None = None


@dataclass(frozen=True)
class Match:
    """A value a path found, and the path that names it alone: ``alert.mitre[1].tactic``
    for one item of ``alert.mitre[].tactic``."""

    path: str
    value: Any


def parse(path: str) -> tuple[Step, ...]:
    """The steps ``path`` takes. An ``InputError`` says where it cannot be read."""
    if path.strip() == ".":
        return ()
    steps: list[Step] = []
    position = 0
    while position < len(path):
        found = _PART.match(path, position)
        if found is None or (steps and found.group("name") and not found.group("dot")):
            raise InputError(
                f"cannot read the field path {path!r} at character {position + 1}", hint=SYNTAX
            )
        steps.append(_step(found))
        position = found.end()
    if not steps:
        raise InputError("the field path is empty", hint=SYNTAX)
    return tuple(steps)


def resolve(data: Any, steps: Sequence[Step]) -> list[Match]:
    """Every value ``steps`` reach in ``data``, in order. Where ``[]`` fans out, an item
    without the rest of the path is passed over; a ``NotFoundError`` says when nothing at
    all is there, and what is."""
    found = [Match("", data)]
    for number, step in enumerate(steps):
        following = [match for current in found for match in _take(current, step)]
        if not following:
            raise NotFoundError(
                f"nothing at {display(steps[: number + 1])}", hint=_what_is_there(found[0])
            )
        found = following
    return [Match(match.path or ".", match.value) for match in found]


def display(steps: Sequence[Step]) -> str:
    """``steps`` written as a path, the way ``parse`` reads it."""
    path = ""
    for step in steps:
        if step.key is not None:
            path = key_path(path, step.key)
        elif step.index is not None:
            path = f"{path}[{step.index}]"
        else:
            path = f"{path}[]"
    return path or "."


def _step(found: re.Match[str]) -> Step:
    if found.group("name"):
        return Step(key=found.group("name"))
    if found.group("index") is not None:
        return Step(index=int(found.group("index")))
    if found.group("every") is not None:
        return Step()
    quoted = found.group("double") if found.group("double") is not None else found.group("single")
    return Step(key=re.sub(r"\\(.)", r"\1", quoted, flags=re.DOTALL))


def _take(current: Match, step: Step) -> list[Match]:
    value = current.value
    if step.key is not None:
        if isinstance(value, dict) and step.key in value:
            return [Match(key_path(current.path, step.key), value[step.key])]
        return []
    if step.index is not None:
        if isinstance(value, list) and -len(value) <= step.index < len(value):
            position = step.index % len(value)
            return [Match(f"{current.path}[{position}]", value[position])]
        return []
    if isinstance(value, list):
        return [Match(f"{current.path}[{n}]", item) for n, item in enumerate(value)]
    if isinstance(value, dict):
        return [Match(key_path(current.path, key), item) for key, item in value.items()]
    return []


def key_path(path: str, key: str) -> str:
    """``path`` followed by ``key``: ``alert.severity``, or ``alert["odd.key"]`` for a key a
    plain name cannot spell. An empty ``path`` is the top of the document."""
    if _PLAIN_KEY.fullmatch(key):
        return f"{path}.{key}" if path else key
    escaped = key.replace("\\", "\\\\").replace('"', '\\"')
    return f'{path}["{escaped}"]'


def _what_is_there(match: Match) -> str:
    where = f"{match.path} is" if match.path else "the document is"
    value = match.value
    if isinstance(value, dict):
        if not value:
            return f"{where} an empty object"
        keys = list(value)
        shown = ", ".join(key_path("", key) for key in keys[:_KEYS_SHOWN])
        more = f" and {len(keys) - _KEYS_SHOWN} more" if len(keys) > _KEYS_SHOWN else ""
        return f"{where} an object with: {shown}{more}"
    if isinstance(value, list):
        if not value:
            return f"{where} an empty list"
        return f"{where} a list of {len(value)}: [0] to [{len(value) - 1}], or [] for each"
    return f"{where} {_kind(value)}, with no keys or items"


def _kind(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true or false"
    if isinstance(value, int | float):
        return "a number"
    return "a string"
