"""Evaluating a policy rule's conditions against a resource, as Azure Policy does.

A condition is ``allOf``, ``anyOf`` or ``not`` of others, or a comparison: of a field
(``{"field": "type", "equals": "..."}``), of a value (``{"value": "[...]", "less": 3}``), or
of a count (``{"count": {"field": "...[*]", "where": {...}}, "greater": 0}``).

How each operator compares, from Microsoft's reference and, where it is silent, the reading
taken here (``docs/policy-evaluation-notes.md`` lists those):

- ``equals``, ``like``, ``contains``, ``in``, ``containsKey`` and their opposites compare
  text in any case; a boolean or number compared with text is compared as its text, so
  ``true`` equals ``"true"``. ``like`` takes one ``*``.
- ``match`` and ``notMatch`` compare case and all: ``#`` is a digit, ``?`` a letter, ``.``
  any character, anything else itself. ``matchInsensitively`` ignores case.
- ``less``, ``lessOrEquals``, ``greater`` and ``greaterOrEquals`` compare two numbers, or two
  strings in any case; anything else fails the evaluation, as Microsoft says it does. A
  missing value is not less or greater than anything.
- ``exists`` takes true or false; a property that is missing or null does not exist.
- A field condition on a ``[*]`` alias is true when it is true of every member, so of an
  empty or missing array too.
- ``allOf`` and ``anyOf`` stop at the first condition that decides them.

Public API::

    context = Context(resource, catalogue, parameters, now)
    conditions = Conditions(context, trace=[])
    matched = conditions.test(rule["if"], ("if",))
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.microsoft.policy import expressions
from libre_devops_helpers.microsoft.policy.aliases import Catalogue
from libre_devops_helpers.microsoft.policy.expressions import (
    TemplateFailure,
    as_text,
    has,
    kind,
    lookup,
)
from libre_devops_helpers.microsoft.policy.resources import (
    Resource,
    Stars,
    find_alias,
    path_segments,
    read_alias,
    resolve,
    star_prefix,
    under,
)

# Azure's limit on the members of one value count; past it the evaluation fails.
VALUE_COUNT_LIMIT = 100
_COUNT_NAME = re.compile(r"[A-Za-z0-9]+")
Path = tuple[str | int, ...]


@dataclass
class Context:
    """What a rule is evaluated with: the resource its field conditions read, the aliases,
    the parameters' values, the time, and what is known of the request and the assignment.

    ``function_resource`` is what ``field()`` reads when that is another resource: in an
    ``existenceCondition``, field conditions read the related resource and ``field()`` the
    resource the rule's ``if`` matched."""

    resource: Resource
    catalogue: Catalogue
    parameters: Mapping[str, Any]
    now: datetime
    request: Mapping[str, Any] = field(default_factory=dict)
    policy: Mapping[str, Any] = field(default_factory=dict)
    function_resource: Resource | None = None


@dataclass(frozen=True)
class Frame:
    """One member of a count being evaluated: the member, the count's name (a value count)
    or alias (a field count), and every star bound while it is."""

    member: Any
    name: str = ""
    alias: str = ""
    prefix: tuple[str, ...] = ()
    stars: Stars = field(default_factory=dict)


@dataclass(frozen=True)
class Step:
    """One condition evaluated, for ``--explain``: where in the rule, what it says, the value
    it compared, and the result. ``members`` numbers the count members it was evaluated for."""

    path: Path
    condition: str
    value: Any
    result: bool
    where: str = ""
    members: tuple[int, ...] = ()

    @property
    def shown_path(self) -> str:
        """The path as text, ``if.allOf[0].not``, with the count members it was evaluated for."""
        text = ""
        for part in self.path:
            text += f"[{part}]" if isinstance(part, int) else (f".{part}" if text else part)
        if self.members:
            text += " (member " + ", ".join(str(number + 1) for number in self.members) + ")"
        return text


def _key(node: Mapping[str, Any], name: str) -> str | None:
    """The key of ``node`` that is ``name`` in any case, as Azure reads a rule's keys."""
    if name in node:
        return name
    folded = name.casefold()
    return next((key for key in node if key.casefold() == folded), None)


# Comparing ----------------------------------------------------------------------------


def same(left: Any, right: Any) -> bool:
    """Whether two values are equal as ``equals`` compares them."""
    if left is None or right is None:
        return left is None and right is None
    if isinstance(left, str) or isinstance(right, str):
        if isinstance(left, list | Mapping) or isinstance(right, list | Mapping):
            return False
        return as_text(left).casefold() == as_text(right).casefold()
    if isinstance(left, bool) or isinstance(right, bool):
        return left is right
    if isinstance(left, int | float) and isinstance(right, int | float):
        return left == right
    if isinstance(left, list) and isinstance(right, list):
        return len(left) == len(right) and all(map(same, left, right))
    if isinstance(left, Mapping) and isinstance(right, Mapping):
        return len(left) == len(right) and all(
            has(right, key) and same(value, lookup(right, key)) for key, value in left.items()
        )
    return False


def _like(value: Any, pattern: Any) -> bool:
    text = as_text(pattern)
    if text.count("*") > 1:
        raise InputError(
            f"like and notLike take one * wildcard, and {text!r} has {text.count('*')}",
            hint="Azure refuses the definition; use match, or anyOf with two conditions",
        )
    if value is None or isinstance(value, list | Mapping):
        return False
    regex = ".*".join(re.escape(part) for part in text.split("*"))
    return re.fullmatch(regex, as_text(value), re.IGNORECASE | re.DOTALL) is not None


def match_pattern(pattern: str) -> str:
    """A ``match`` pattern as a regular expression: ``#`` a digit, ``?`` a letter, ``.`` any
    character, anything else itself."""
    parts = {"#": "[0-9]", "?": "[A-Za-z]", ".": "."}
    return "".join(parts.get(character, re.escape(character)) for character in pattern)


def _matcher(flags: int) -> Callable[[Any, Any], bool]:
    def matches(value: Any, pattern: Any) -> bool:
        if not isinstance(value, str | int | float) or isinstance(value, bool):
            return False
        regex = match_pattern(as_text(pattern))
        return re.fullmatch(regex, as_text(value), flags | re.DOTALL) is not None

    return matches


def _contains(value: Any, target: Any) -> bool:
    if isinstance(value, str):
        return as_text(target).casefold() in value.casefold()
    if isinstance(value, list):
        return any(same(member, target) for member in value)
    return False


def _in(value: Any, target: Any) -> bool:
    if not isinstance(target, list):
        raise InputError(f"in and notIn take an array, not {kind(target)}")
    return any(same(value, member) for member in target)


def _contains_key(value: Any, target: Any) -> bool:
    return isinstance(value, Mapping) and has(value, as_text(target))


def _ordered(name: str, compare: Callable[[Any, Any], bool]) -> Callable[[Any, Any], bool]:
    def check(value: Any, target: Any) -> bool:
        if value is None:
            return False
        numbers = [
            isinstance(item, int | float) and not isinstance(item, bool) for item in (value, target)
        ]
        if all(numbers):
            return compare(value, target)
        if isinstance(value, str) and isinstance(target, str):
            return compare(value.casefold(), target.casefold())
        raise TemplateFailure(
            f"{name} compares two numbers or two strings, not {kind(value)} with {kind(target)}"
        )

    return check


def _exists(value: Any, target: Any) -> bool:
    wanted = target
    if isinstance(target, str) and target.lower() in ("true", "false"):
        wanted = target.lower() == "true"
    if not isinstance(wanted, bool):
        raise InputError(f"exists takes true or false, not {target!r}")
    return (value is not None) == wanted


def _negated(check: Callable[[Any, Any], bool]) -> Callable[[Any, Any], bool]:
    return lambda value, target: not check(value, target)


_POSITIVE: dict[str, Callable[[Any, Any], bool]] = {
    "equals": same,
    "like": _like,
    "match": _matcher(0),
    "matchInsensitively": _matcher(re.IGNORECASE),
    "contains": _contains,
    "in": _in,
    "containsKey": _contains_key,
}
OPERATORS: dict[str, Callable[[Any, Any], bool]] = {
    **_POSITIVE,
    **{"not" + name[0].upper() + name[1:]: _negated(check) for name, check in _POSITIVE.items()},
    "less": _ordered("less", lambda left, right: left < right),
    "lessOrEquals": _ordered("lessOrEquals", lambda left, right: left <= right),
    "greater": _ordered("greater", lambda left, right: left > right),
    "greaterOrEquals": _ordered("greaterOrEquals", lambda left, right: left >= right),
    "exists": _exists,
}
_OPERATOR_NAMES = {name.casefold(): name for name in OPERATORS}


# Evaluating ---------------------------------------------------------------------------


class Conditions:
    """Evaluates conditions in one context, recording each in ``trace`` when given.

    With ``counted`` (field names in lower case), only field conditions on those fields
    count, as Azure decides whether a rule applies to a resource: every other condition is
    taken as true, or as false under a ``not``, so it never decides."""

    def __init__(
        self,
        context: Context,
        *,
        frames: Sequence[Frame] = (),
        members: tuple[int, ...] = (),
        trace: list[Step] | None = None,
        counted: frozenset[str] | None = None,
        locate: Callable[[Path], str] | None = None,
    ) -> None:
        self.context = context
        self.frames = tuple(frames)
        self.members = members
        self.trace = trace
        self.counted = counted
        self.locate = locate
        self.stars: Stars = frames[-1].stars if frames else {}
        self.scope = RuleScope(self)

    def test(self, node: Any, path: Path, negated: bool = False) -> bool:
        """Whether the condition ``node`` (at ``path`` in the rule) is true."""
        if not isinstance(node, Mapping):
            raise InputError(f"{self.where(path)}: a condition is an object, not {kind(node)}")
        logical = self._logical(node, path, negated)
        if logical is not None:
            return logical
        operator = self._operator(node, path)
        if _key(node, "field") is not None:
            return self._field(node, operator, path, negated)
        if _key(node, "value") is not None:
            return self._value(node, operator, path, negated)
        if _key(node, "count") is not None:
            return self._count(node, operator, path, negated)
        raise InputError(f"{self.where(path)}: a condition needs field, value or count")

    def where(self, path: Path) -> str:
        """Where ``path`` is in the definition's file, or the path itself."""
        shown = Step(path, "", None, False).shown_path
        place = self.locate(path) if self.locate is not None else ""
        return f"{place} ({shown})" if place else shown

    def child(self, frame: Frame, number: int) -> Conditions:
        """These conditions with one more count member being evaluated."""
        return Conditions(
            self.context,
            frames=(*self.frames, frame),
            members=(*self.members, number),
            trace=self.trace,
            counted=self.counted,
            locate=self.locate,
        )

    def _logical(self, node: Mapping[str, Any], path: Path, negated: bool) -> bool | None:
        for name in ("allOf", "anyOf"):
            key = _key(node, name)
            if key is None:
                continue
            members = node[key]
            if not isinstance(members, list):
                raise InputError(f"{self.where((*path, key))}: {name} takes an array of conditions")
            results = (
                self.test(item, (*path, key, number), negated)
                for number, item in enumerate(members)
            )
            return all(results) if name == "allOf" else any(results)
        key = _key(node, "not")
        if key is None:
            return None
        return not self.test(node[key], (*path, key), not negated)

    def _operator(self, node: Mapping[str, Any], path: Path) -> str:
        found = [key for key in node if key.casefold() in _OPERATOR_NAMES]
        others = [key for key in node if key.casefold() not in _OPERATOR_NAMES]
        others = [key for key in others if key.casefold() not in ("field", "value", "count")]
        if others:
            raise InputError(
                f"{self.where(path)}: {others[0]!r} is not an operator",
                hint="the operators: " + ", ".join(OPERATORS),
            )
        if len(found) != 1:
            raise InputError(
                f"{self.where(path)}: a condition takes one operator, not {len(found)}"
            )
        return found[0]

    def _target(self, node: Mapping[str, Any], operator: str) -> Any:
        return expressions.evaluate_text(node[operator], self.scope)

    def _compare(self, operator: str, value: Any, target: Any, *, collection: bool = False) -> bool:
        check = OPERATORS[_OPERATOR_NAMES[operator.casefold()]]
        if collection:
            return all(check(member, target) for member in value)
        return check(value, target)

    def _field(self, node: Mapping[str, Any], operator: str, path: Path, negated: bool) -> bool:
        written = node[_key(node, "field") or "field"]
        name = expressions.evaluate_text(written, self.scope)
        if not isinstance(name, str):
            raise InputError(f"{self.where(path)}: field names a field, not {kind(name)}")
        if self.counted is not None and name.lower() not in self.counted:
            return not negated
        found = resolve(self.context.resource, name, self.context.catalogue, self.stars)
        target = self._target(node, operator)
        shown = list(found.values) if found.collection else found.value
        result = self._compare(operator, shown, target, collection=found.collection)
        self._record(path, f"field {name} {operator} {_shown(target)}", shown, result)
        return result

    def _value(self, node: Mapping[str, Any], operator: str, path: Path, negated: bool) -> bool:
        if self.counted is not None:
            return not negated
        written = node[_key(node, "value") or "value"]
        value = expressions.evaluate_text(written, self.scope)
        target = self._target(node, operator)
        result = self._compare(operator, value, target)
        self._record(path, f"value {_shown(written)} {operator} {_shown(target)}", value, result)
        return result

    def _count(self, node: Mapping[str, Any], operator: str, path: Path, negated: bool) -> bool:
        if self.counted is not None:
            return not negated
        spec = node[_key(node, "count") or "count"]
        count_path = (*path, _key(node, "count") or "count")
        if not isinstance(spec, Mapping):
            raise InputError(f"{self.where(count_path)}: count is an object")
        frames, what = self._members(spec, count_path)
        where_key = _key(spec, "where")
        total = 0
        for number, frame in enumerate(frames):
            matched = where_key is None or self.child(frame, number).test(
                spec[where_key], (*count_path, where_key)
            )
            total += int(matched)
        target = self._target(node, operator)
        result = self._compare(operator, total, target)
        self._record(path, f"count of {what} {operator} {_shown(target)}", total, result)
        return result

    def _members(self, spec: Mapping[str, Any], path: Path) -> tuple[list[Frame], str]:
        field_key, value_key = _key(spec, "field"), _key(spec, "value")
        if (field_key is None) == (value_key is None):
            raise InputError(f"{self.where(path)}: count takes a field or a value")
        if field_key is not None:
            return self._field_members(spec[field_key], path)
        return self._value_members(spec, spec[value_key or "value"], path)

    def _field_members(self, written: Any, path: Path) -> tuple[list[Frame], str]:
        name = expressions.evaluate_text(written, self.scope)
        if not isinstance(name, str):
            raise InputError(f"{self.where(path)}: count.field names an alias, not {kind(name)}")
        alias = find_alias(name, self.context.catalogue)
        prefix = star_prefix(alias)
        found = read_alias(self.context.resource, alias, self.stars)
        frames = [
            Frame(value, alias=alias.name.lower(), prefix=prefix, stars={**self.stars, **chain})
            for value, chain in zip(found.values, found.chains, strict=True)
        ]
        return frames, alias.name

    def _value_members(
        self, spec: Mapping[str, Any], written: Any, path: Path
    ) -> tuple[list[Frame], str]:
        name_key = _key(spec, "name")
        name = spec[name_key] if name_key is not None else "default"
        if not isinstance(name, str) or not _COUNT_NAME.fullmatch(name):
            raise InputError(
                f"{self.where(path)}: a count's name is letters and digits, not {name!r}"
            )
        members = expressions.evaluate_text(written, self.scope)
        if not isinstance(members, list):
            raise TemplateFailure(f"count.value gives {kind(members)}, not an array")
        if len(members) > VALUE_COUNT_LIMIT:
            raise TemplateFailure(
                f"count.value gives {len(members)} members, past Azure's limit of "
                f"{VALUE_COUNT_LIMIT}, so the evaluation fails"
            )
        frames = [Frame(member, name=name.lower(), stars=self.stars) for member in members]
        return frames, f"value {_shown(written)}"

    def _record(self, path: Path, condition: str, value: Any, result: bool) -> None:
        if self.trace is None:
            return
        place = self.locate(path) if self.locate is not None else ""
        self.trace.append(Step(path, condition, value, result, place, self.members))


def _shown(value: Any) -> str:
    return value if isinstance(value, str) else json.dumps(value, separators=(",", ":"))


class RuleScope:
    """What an expression in a rule reads: the parameters, the fields, the count members,
    the time, the request and the assignment."""

    def __init__(self, conditions: Conditions) -> None:
        self._conditions = conditions
        self._context = conditions.context

    def parameter(self, name: str) -> Any:
        """The parameter's value. Raises ``InputError`` for one the definition does not have."""
        found = lookup(self._context.parameters, name)
        if found is expressions.MISSING:
            raise InputError(
                f"the rule reads parameters({name!r}), which the definition does not declare"
            )
        return found

    def field(self, name: str) -> Any:
        """``field(name)`` in the resource the rule matched."""
        own = self._context.function_resource is None
        resource = self._context.function_resource or self._context.resource
        stars = self._conditions.stars if own else {}
        return resolve(resource, name, self._context.catalogue, stars).as_function_value()

    def current(self, name: str | None) -> Any:
        """``current(name)``: the member of the count it names, or a property of it."""
        frames = self._conditions.frames
        if not frames:
            raise InputError("current() is for the where of a count, and is outside one")
        if name is None:
            if len(frames) > 1:
                raise InputError(
                    "current() without a name is for a count that is not nested: name the count"
                )
            return frames[-1].member
        lowered = name.lower()
        for frame in reversed(frames):
            if lowered in (frame.name, frame.alias):
                return frame.member
        return self._current_property(name, frames)

    def _current_property(self, name: str, frames: Sequence[Frame]) -> Any:
        alias = find_alias(name, self._context.catalogue)
        segments = path_segments(alias)
        for frame in reversed(frames):
            if frame.prefix and under(frame.prefix, segments):
                found = read_alias(self._context.resource, alias, frame.stars)
                return list(found.values) if found.collection else found.value
        raise InputError(f"current({name!r}) names no count it is inside")

    def now(self) -> datetime:
        """The time ``utcNow()`` gives."""
        return self._context.now

    def request_context(self) -> dict[str, Any]:
        """What is known of the request."""
        return dict(self._context.request)

    def policy(self) -> dict[str, Any]:
        """The assignment and definition being evaluated."""
        return dict(self._context.policy)

    def resource_group(self) -> dict[str, Any]:
        """The resource group of the resource the rule matched."""
        resource = self._context.function_resource or self._context.resource
        if not resource.resource_group:
            raise InputError(
                "the rule calls resourceGroup(), and the resource has no id in a resource group",
                hint="give the resource its id",
            )
        group_id = (
            f"/subscriptions/{resource.subscription}/resourceGroups/{resource.resource_group}"
        )
        return {
            "id": group_id,
            "name": resource.resource_group,
            "type": "Microsoft.Resources/resourceGroups",
        }

    def subscription(self) -> dict[str, Any]:
        """The subscription of the resource the rule matched."""
        resource = self._context.function_resource or self._context.resource
        if not resource.subscription:
            raise InputError(
                "the rule calls subscription(), and the resource has no id in a subscription",
                hint="give the resource its id",
            )
        return {
            "id": f"/subscriptions/{resource.subscription}",
            "subscriptionId": resource.subscription,
        }
