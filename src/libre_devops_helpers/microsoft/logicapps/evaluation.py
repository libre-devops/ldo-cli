"""Workflow Definition Language expressions evaluated: what each one produces.

The resource provider's validate endpoint says an expression parses and type-checks; it
cannot say what the expression gives. This evaluates one against values you supply (the
trigger body, parameters, other actions' results), offline, reading it with
``expressions``.

It is strict where the engine is: ``length()`` of null, ``join()`` of a non-array,
``replace()`` or ``toLower()`` of null, ``concat()`` of a number, and an index into null
without ``?`` all raise, as they fail a run. Two behaviours follow the engine and are
easy to forget: ``concat()`` takes null as an empty string, and ``if()``, ``and()`` and
``or()`` evaluate every argument, so the branch not taken must be null-safe too. A
function this does not model raises rather than guessing, and one the language does not
have is named as such, with the one meant.

Dates are UTC ISO 8601 text, written with .NET format strings (``timestamps``).
``utcNow()`` is the time the run is given and ``guid()`` counts up from one, so a run
gives the same output every time.

Public API::

    from libre_devops_helpers.microsoft.logicapps.evaluation import Evaluator

    Evaluator(trigger={"title": "Phish"}).value("@{toUpper(triggerBody()?['title'])}")
"""

from __future__ import annotations

import json
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from libre_devops_helpers.core import util
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.microsoft.logicapps import expressions
from libre_devops_helpers.microsoft.logicapps.expressions import (
    Call,
    ExpressionError,
    Literal,
    Node,
    parse,
    segments,
)
from libre_devops_helpers.microsoft.logicapps.timestamps import (
    format_timestamp,
    parse_timestamp,
    shift,
    start_of,
)


class EvaluationError(InputError):
    """A definition cannot be evaluated: an expression the engine would fail on at run
    time, or an action that cannot run offline. ``action`` is the path of the action it
    happened in, once known."""

    def __init__(self, message: str, *, hint: str | None = None, action: str | None = None):
        super().__init__(f"{action}: {message}" if action else message, hint=hint)
        self.action = action


def as_text(value: Any) -> str:
    """``value`` as interpolation writes it: null empty, booleans lower case, JSON for
    objects and arrays."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return ""
    if isinstance(value, Mapping | list):
        return json.dumps(value)
    return str(value)


# The functions that need nothing but their arguments ------------------------------------


def _string_argument(name: str, value: Any) -> str:
    if not isinstance(value, str):
        raise EvaluationError(f"{name}() of {value!r}: it takes a string")
    return value


def _boolean_argument(name: str, value: Any) -> bool:
    if not isinstance(value, bool):
        raise EvaluationError(f"{name}() of {value!r}: it takes true or false")
    return value


def _concat(*values: Any) -> str:
    # Null concatenates as empty (live runs depend on it, since if() evaluates both
    # branches); any other non-string is an error, so a missing string() is caught.
    for value in values:
        if value is not None and not isinstance(value, str):
            raise EvaluationError(f"concat() given {value!r}: wrap it in string()")
    return "".join(value or "" for value in values)


def _if(condition: Any, then: Any, otherwise: Any) -> Any:
    return then if _boolean_argument("if", condition) else otherwise


def _and(*values: Any) -> bool:
    return all([_boolean_argument("and", value) for value in values])


def _or(*values: Any) -> bool:
    return any([_boolean_argument("or", value) for value in values])


def _length(value: Any) -> int:
    if value is None:
        raise EvaluationError("length() of null")
    return len(value)


def _empty(value: Any) -> bool:
    return value is None or len(value) == 0


def _join(values: Any, separator: str) -> str:
    if not isinstance(values, list):
        raise EvaluationError(f"join() of {values!r}: it takes an array")
    return separator.join(as_text(value) for value in values)


def _first(value: Any) -> Any:
    if isinstance(value, list):
        return value[0] if value else None
    return _string_argument("first", value)[:1]


def _last(value: Any) -> Any:
    if isinstance(value, list):
        return value[-1] if value else None
    return _string_argument("last", value)[-1:]


def _contains(collection: Any, value: Any) -> bool:
    if not isinstance(collection, str | list | Mapping):
        raise EvaluationError(f"contains() on {collection!r}")
    return value in collection


def _union(*collections: Any) -> list[Any]:
    found: list[Any] = []
    for collection in collections:
        for item in collection:
            if item not in found:
                found.append(item)
    return found


def _replace(text: Any, old: str, new: str) -> str:
    return _string_argument("replace", text).replace(old, new)


def _substring(text: Any, start: int, length: int | None = None) -> str:
    value = _string_argument("substring", text)
    end = len(value) if length is None else start + length
    if start < 0 or end > len(value):
        raise EvaluationError(f"substring() past the end of {value!r}")
    return value[start:end]


def _text_function(name: str, method: Callable[[str], Any]) -> Callable[[Any], Any]:
    return lambda value: method(_string_argument(name, value))


def _extreme(name: str, pick: Callable[[list[Any]], Any]) -> Callable[..., Any]:
    """min() or max(): of its arguments, or of the one array it is given."""

    def extreme(*values: Any) -> Any:
        items = values[0] if len(values) == 1 and isinstance(values[0], list) else list(values)
        if not items:
            raise EvaluationError(f"{name}() of nothing")
        return pick(items)

    return extreme


def _sort(values: Any, key: str | None = None) -> list[Any]:
    if not isinstance(values, list):
        raise EvaluationError(f"sort() of {values!r}: it takes an array")
    if key is None:
        return sorted(values)
    return sorted(values, key=lambda item: item[key])


def _intersection(first: Any, *others: Any) -> list[Any]:
    return [item for item in _union(first) if all(item in other for other in others)]


def _object_argument(name: str, value: Any) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise EvaluationError(f"{name}() of {value!r}: it takes an object")
    return value


def _add_property(target: Any, name: str, value: Any) -> dict[str, Any]:
    if name in _object_argument("addProperty", target):
        raise EvaluationError(f"addProperty(): {name!r} is already there (setProperty replaces)")
    return {**target, name: value}


def _remove_property(target: Any, name: str) -> dict[str, Any]:
    source = _object_argument("removeProperty", target)
    return {key: value for key, value in source.items() if key != name}


def _add_to_time(timestamp: Any, interval: Any, unit: str, layout: str = "o") -> str:
    return format_timestamp(shift(parse_timestamp(timestamp), interval, unit), layout)


def _subtract_from_time(timestamp: Any, interval: Any, unit: str, layout: str = "o") -> str:
    if not isinstance(interval, int) or isinstance(interval, bool):
        raise EvaluationError(f"subtractFromTime() by {interval!r}: it takes a whole number")
    return _add_to_time(timestamp, -interval, unit, layout)


def _add_unit(unit: str) -> Callable[..., str]:
    """addDays(), addHours() and the rest: addToTime() with the unit fixed."""
    return lambda timestamp, interval, layout="o": _add_to_time(timestamp, interval, unit, layout)


def _start_of(unit: str) -> Callable[..., str]:
    """startOfDay(), startOfHour() and startOfMonth()."""
    return lambda timestamp, layout="o": format_timestamp(
        start_of(parse_timestamp(timestamp), unit), layout
    )


_FUNCTIONS: dict[str, Callable[..., Any]] = {
    "concat": _concat,
    "coalesce": lambda *values: next((value for value in values if value is not None), None),
    "string": as_text,
    "if": _if,
    "and": _and,
    "or": _or,
    "not": lambda value: not _boolean_argument("not", value),
    "equals": lambda left, right: left == right,
    "greater": lambda left, right: left > right,
    "greaterorequals": lambda left, right: left >= right,
    "less": lambda left, right: left < right,
    "lessorequals": lambda left, right: left <= right,
    "length": _length,
    "empty": _empty,
    "join": _join,
    "take": lambda value, count: value[:count],
    "skip": lambda value, count: value[count:],
    "first": _first,
    "last": _last,
    "split": lambda text, separator: _string_argument("split", text).split(separator),
    "tolower": _text_function("toLower", str.lower),
    "toupper": _text_function("toUpper", str.upper),
    "trim": _text_function("trim", str.strip),
    "startswith": lambda text, prefix: _string_argument("startsWith", text).startswith(prefix),
    "endswith": lambda text, suffix: _string_argument("endsWith", text).endswith(suffix),
    "indexof": lambda text, part: _string_argument("indexOf", text).find(part),
    "substring": _substring,
    "replace": _replace,
    "contains": _contains,
    "union": _union,
    "createarray": lambda *values: list(values),
    "int": int,
    "float": float,
    "add": lambda left, right: left + right,
    "sub": lambda left, right: left - right,
    "mul": lambda left, right: left * right,
    "json": lambda text: json.loads(text) if isinstance(text, str) else text,
    "decodeuricomponent": _text_function("decodeUriComponent", urllib.parse.unquote),
    "encodeuricomponent": _text_function(
        "encodeUriComponent", lambda text: urllib.parse.quote(text, safe="")
    ),
    "lastindexof": lambda text, part: _string_argument("lastIndexOf", text).rfind(part),
    "min": _extreme("min", min),
    "max": _extreme("max", max),
    "sort": _sort,
    "reverse": lambda values: values[::-1],
    "intersection": _intersection,
    "range": lambda start, count: list(range(start, start + count)),
    "addproperty": _add_property,
    "setproperty": lambda target, name, value: {
        **_object_argument("setProperty", target),
        name: value,
    },
    "removeproperty": _remove_property,
    "formatdatetime": lambda timestamp, layout="o": format_timestamp(
        parse_timestamp(timestamp), layout
    ),
    "addtotime": _add_to_time,
    "subtractfromtime": _subtract_from_time,
    "addseconds": _add_unit("Second"),
    "addminutes": _add_unit("Minute"),
    "addhours": _add_unit("Hour"),
    "adddays": _add_unit("Day"),
    "startofhour": _start_of("hour"),
    "startofday": _start_of("day"),
    "startofmonth": _start_of("month"),
    "dayofmonth": lambda timestamp: parse_timestamp(timestamp).day,
    "dayofweek": lambda timestamp: (parse_timestamp(timestamp).weekday() + 1) % 7,  # Sunday 0
    "dayofyear": lambda timestamp: parse_timestamp(timestamp).timetuple().tm_yday,
}


# The evaluator ---------------------------------------------------------------------------


@dataclass
class Evaluator:
    """Evaluates expressions against a run's state: the trigger body, parameter values,
    each action's result so far, initialised variables, and the loops it is inside.

    ``results`` maps an action's name to what ``actions()`` gives for it: its ``status``
    and, when it produced any, ``inputs`` and ``outputs``. ``scopes`` names the actions
    each container holds, for ``result()``. ``now`` is what ``utcNow()`` gives; with none,
    ``utcNow()`` raises rather than read the clock, so a run can be repeated exactly.
    """

    trigger: Any = None
    parameters: Mapping[str, Any] = field(default_factory=dict)
    results: dict[str, dict[str, Any]] = field(default_factory=dict)
    variables: dict[str, Any] = field(default_factory=dict)
    items: list[tuple[str | None, Any]] = field(default_factory=list)  # (Foreach name, item)
    iterations: dict[str, int] = field(default_factory=dict)  # Until name -> 0-based index
    scopes: dict[str, list[str]] = field(default_factory=dict)
    now: datetime | None = None
    workflow_name: str | None = None
    _guids: int = field(default=0, init=False, repr=False)
    _state_functions: dict[str, Callable[..., Any]] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._state_functions = {
            "triggerbody": self._trigger_body,
            "triggeroutputs": lambda: {"body": self._trigger_body()},
            "parameters": self._parameter,
            "variables": self._variable,
            "item": self._item,
            "items": self._loop_item,
            "iterationindexes": self._iteration,
            "actions": self._result,
            "outputs": self._outputs,
            "body": self._body,
            "result": self._scope_results,
            "utcnow": self._utc_now,
            "guid": self._guid,
            "workflow": self._workflow,
        }

    def evaluate(self, node: Node) -> Any:
        """The value of one parsed expression."""
        if isinstance(node, Literal):
            return node.value
        if isinstance(node, Call):
            return self.call(node.name, [self.evaluate(argument) for argument in node.arguments])
        return _index(self.evaluate(node.base), self.evaluate(node.key), node.safe)

    def call(self, name: str, arguments: Sequence[Any]) -> Any:
        """Call function ``name`` (case does not matter) with evaluated arguments."""
        problem = expressions.function_problem(name)
        if problem is not None and problem.severity == "error":
            raise EvaluationError(problem.message)
        lowered = util.ascii_lower(name)
        function = self._state_functions.get(lowered) or _FUNCTIONS.get(lowered)
        if function is None:
            raise EvaluationError(
                f"function not modelled: {name}()",
                hint="mock the action that calls it, so its result is given rather than run",
            )
        try:
            return function(*arguments)
        except (TypeError, ValueError, KeyError, IndexError, ZeroDivisionError) as exc:
            raise EvaluationError(f"{name}() cannot take {list(arguments)!r}: {exc}") from None

    def value(self, raw: Any) -> Any:
        """A definition value evaluated: ``@expr``, ``@{...}`` within text, or an object
        or array of them."""
        if isinstance(raw, Mapping):
            return {key: self.value(item) for key, item in raw.items()}
        if isinstance(raw, list):
            return [self.value(item) for item in raw]
        if not isinstance(raw, str):
            return raw
        parts = _read(raw)
        if len(parts) == 1 and not isinstance(parts[0], str) and not raw.startswith("@{"):
            return self.evaluate(parts[0])
        return "".join(
            text if isinstance(text, str) else as_text(self.evaluate(text)) for text in parts
        )

    def condition(self, raw: Any) -> bool:
        """An If, Until or Switch condition: an expression, or the designer's object form
        (``{"and": [{"equals": [a, b]}]}``). It must come out true or false."""
        result = self._condition_object(raw) if isinstance(raw, Mapping) else self.value(raw)
        if not isinstance(result, bool):
            raise EvaluationError(f"a condition gave {result!r}, not true or false")
        return result

    def _condition_object(self, raw: Mapping[str, Any]) -> bool:
        if len(raw) != 1:
            raise EvaluationError(f"a condition object has one operator, not {list(raw)}")
        ((operator, operands),) = raw.items()
        if operator in ("and", "or"):
            results = [self.condition(operand) for operand in operands]
            return all(results) if operator == "and" else any(results)
        if operator == "not":
            return not self.condition(operands)
        return bool(self.call(operator, [self.value(operand) for operand in operands]))

    # The functions that read the run's state ------------------------------------------

    def _trigger_body(self) -> Any:
        if self.trigger is None:
            raise EvaluationError("triggerBody(): no trigger body was given")
        return self.trigger

    def _parameter(self, name: str) -> Any:
        if name not in self.parameters:
            raise EvaluationError(f"parameters('{name}') has no value here")
        return self.parameters[name]

    def _variable(self, name: str) -> Any:
        if name not in self.variables:
            raise EvaluationError(f"variables('{name}') before it is initialised")
        return self.variables[name]

    def _item(self) -> Any:
        if not self.items:
            raise EvaluationError("item() outside a Foreach, Filter array or Select: null")
        return self.items[-1][1]

    def _loop_item(self, name: str) -> Any:
        for loop, item in reversed(self.items):
            if loop == name:
                return item
        raise EvaluationError(f"items('{name}') outside that Foreach")

    def _iteration(self, name: str) -> int:
        if name not in self.iterations:
            raise EvaluationError(f"iterationIndexes('{name}') outside that Until")
        return self.iterations[name]

    def _result(self, name: str) -> dict[str, Any]:
        if name not in self.results:
            raise EvaluationError(f"a reference to {name!r}, which has not run")
        return self.results[name]

    def _outputs(self, name: str) -> Any:
        result = self._result(name)
        if "outputs" not in result:
            raise EvaluationError(
                f"outputs('{name}') of an action that gave none ({result['status']})",
                hint="actions('X')?['outputs'] is null-safe where outputs('X') is not",
            )
        return result["outputs"]

    def _scope_results(self, name: str) -> list[dict[str, Any]]:
        if name not in self.scopes:
            raise EvaluationError(f"result('{name}') of an action that holds none, or not yet run")
        return [self.results[member] for member in self.scopes[name] if member in self.results]

    def _utc_now(self, layout: str = "o") -> str:
        if self.now is None:
            raise EvaluationError(
                "utcNow(): no time was given for now", hint="give the run a time to use as now"
            )
        return format_timestamp(self.now, layout)

    def _guid(self, layout: str = "D") -> str:
        self._guids += 1
        digits = f"{self._guids:032x}"
        dashed = f"{digits[:8]}-{digits[8:12]}-{digits[12:16]}-{digits[16:20]}-{digits[20:]}"
        shapes = {"n": digits, "d": dashed, "b": f"{{{dashed}}}", "p": f"({dashed})"}
        if layout.lower() not in shapes:
            raise EvaluationError(f"guid() format is N, D, B or P, not {layout!r}")
        return shapes[layout.lower()]

    def _workflow(self) -> dict[str, Any]:
        run = {"id": "", "name": "offline", "type": "Microsoft.Logic/workflows/runs"}
        name = self.workflow_name or ""
        return {"id": "", "name": name, "type": "Microsoft.Logic/workflows", "run": run}

    def _body(self, name: str) -> Any:
        outputs = self._outputs(name)
        return outputs["body"] if isinstance(outputs, Mapping) and "body" in outputs else outputs


def _read(raw: str) -> list[str | Node]:
    """A definition value in parts: literal text, and each expression read; an
    ``EvaluationError`` saying where, for one that cannot be read."""
    try:
        return [parse(text) if is_one else text for is_one, text in segments(raw)]
    except ExpressionError as exc:
        problems = expressions.problems(raw)
        said = [problem.message for problem in problems if problem.rule == "expression-syntax"]
        raise EvaluationError(said[0] if said else f"cannot read {raw}: {exc.reason}") from None


def _index(base: Any, key: Any, safe: bool) -> Any:
    if base is None:
        if safe:
            return None
        raise EvaluationError(f"index {key!r} into null: use ?[ to get null instead")
    if isinstance(base, Mapping) and key in base:
        return base[key]
    if isinstance(base, list) and isinstance(key, int) and 0 <= key < len(base):
        return base[key]
    if safe:
        return None
    if isinstance(base, Mapping):
        raise EvaluationError(f"no property {key!r}: use ?[ to get null instead")
    raise EvaluationError(f"cannot index {_kind(base)} with {key!r}")


def _kind(value: Any) -> str:
    if isinstance(value, list):
        return f"an array of {len(value)}"
    return type(value).__name__
