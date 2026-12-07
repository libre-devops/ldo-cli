"""Offline checks on a workflow's actions, wherever they are nested.

Each was found by a real defect, and each is something the engine rejects at deploy, or
that deploys cleanly and goes wrong when the workflow runs:

- ``runafter-not-sibling`` (error): ``runAfter`` orders siblings only. Naming an action
  inside another container, one outside the action's own, or its own parent, is rejected
  (``InvalidTemplate``, "must belong to same level"), however clean the names look.
- ``action-shape`` (error): a Filter array (``Query``), Select, Foreach, If, Switch or
  Until missing the inputs its type needs. A Select pasted in as a Query (``from`` and
  ``select``, no ``where``) is the usual one.
- ``variable-write-in-parallel-loop`` (warning): a variable written inside a Foreach that
  runs in parallel, at any depth. Variables are workflow-wide and these writes are not
  safe under parallel passes, so a write can be lost: a check that collects rows can
  fail open.
- ``item-outside-iteration`` (error): ``item()`` is bound inside a Foreach and inside a
  Filter array's ``where`` or a Select's ``select``; anywhere else it is null, and a
  ``toLower(item())`` fails every run. ``items('X')`` must name a Foreach around it.

A templated value (an unrendered ``${...}`` in a ``.json.tftpl``) is never reported:
what it renders to cannot be known here.

Public API::

    from libre_devops_helpers.microsoft.logicapps import action_checks

    for problem in action_checks.problems(document.actions):
        print(problem.severity, problem.rule, problem.message, problem.path)
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from libre_devops_helpers.core import fields, util
from libre_devops_helpers.microsoft.logicapps.document import TOKEN_MARK, ActionNode, action_nodes
from libre_devops_helpers.microsoft.logicapps.expressions import (
    Call,
    ExpressionError,
    Literal,
    calls_in,
    parse,
    segments,
)


@dataclass(frozen=True)
class ActionProblem:
    """Something wrong with an action. ``path`` is where, from the collection of actions
    checked (``Scope``, ``actions``, ``Send``, ``runAfter``, ``Read``), and ``key`` says
    whether the problem is with the key there (an action's name, a ``runAfter`` entry)
    rather than its value."""

    severity: str
    rule: str
    message: str
    path: tuple[str | int, ...]
    key: bool


# What each control and data action needs, as dotted paths into the action.
_NEEDS: dict[str, tuple[str, ...]] = {
    "query": ("inputs.from", "inputs.where"),
    "select": ("inputs.from", "inputs.select"),
    "foreach": ("foreach",),
    "if": ("expression",),
    "switch": ("expression",),
    "until": ("expression", "limit.count", "limit.timeout"),
}
_VARIABLE_WRITES = frozenset(
    {
        "setvariable",
        "appendtoarrayvariable",
        "appendtostringvariable",
        "incrementvariable",
        "decrementvariable",
    }
)
# The keys holding nested actions, which are checked as actions of their own, and the
# notes an action carries, which are never evaluated.
_NOT_OWN = ("actions", "else", "default", "cases", "description", "metadata")
# The inputs each data action evaluates once per item, where item() is bound. A Query's
# select is a Select pasted in as a Query: action-shape reports that, and only that.
_PER_ITEM = {"query": ("where", "select"), "select": ("select",)}


def problems(actions: Mapping[str, Any]) -> list[ActionProblem]:
    """Every problem with ``actions`` (a definition's ``actions``), in rule order."""
    nodes = list(action_nodes(actions))
    return [
        *_run_after_problems(nodes),
        *_shape_problems(nodes),
        *_parallel_write_problems(nodes),
        *_iteration_problems(nodes),
    ]


def _kind(action: Mapping[str, Any]) -> str:
    return util.ascii_lower(fields.text(action, "type"))


def _templated(value: Any) -> bool:
    return isinstance(value, str) and TOKEN_MARK in value


# runAfter levels ---------------------------------------------------------------------


def _run_after_problems(nodes: Sequence[ActionNode]) -> list[ActionProblem]:
    """Each ``runAfter`` key naming the action itself, or an action at another level.

    A check that only asks whether the name is declared somewhere passes all of these.
    A key declared nowhere is not reported: that is a missing reference, not a level.
    """
    paths = {node.name: node.path for node in nodes}
    found: list[ActionProblem] = []
    for node in nodes:
        for key in fields.mapping(node.action.get("runAfter")):
            if key == node.name:
                message = f"{node.path} runs after itself"
            elif key in paths and key not in node.siblings:
                message = (
                    f"{node.path} runs after {paths[key]}, which is not at the same level: "
                    "runAfter can only name an action in the same collection as this one"
                )
            else:
                continue
            place = (*node.keys, "runAfter", key)
            found.append(ActionProblem("error", "runafter-not-sibling", message, place, True))
    return found


# Shapes ------------------------------------------------------------------------------


def _shape_problems(nodes: Sequence[ActionNode]) -> list[ActionProblem]:
    """Control and data actions missing what their type needs."""
    found: list[ActionProblem] = []
    for node in nodes:
        kind = _kind(node.action)
        missing = [key for key in _NEEDS.get(kind, ()) if not _present(node.action, key)]
        said = [f"has no {', '.join(missing)}, which its type needs"] if missing else []
        if kind == "query" and _present(node.action, "inputs.select", unknown=False):
            said.append(
                "carries inputs.select, which a Query does not take: is this meant to be a Select?"
            )
        if said:
            label = fields.text(node.action, "type")
            message = f"{node.path} ({label}) " + "; it ".join(said)
            found.append(ActionProblem("error", "action-shape", message, node.keys, True))
    return found


def _present(action: Mapping[str, Any], dotted: str, *, unknown: bool = True) -> bool:
    """Whether ``dotted`` is in ``action``; ``unknown`` when a template decides it."""
    value: Any = action
    for key in dotted.split("."):
        if _templated(value):
            return unknown
        if not isinstance(value, Mapping) or key not in value:
            return False
        value = value[key]
    return True


# Variable writes under a parallel Foreach ----------------------------------------------


def _parallel_write_problems(nodes: Sequence[ActionNode]) -> list[ActionProblem]:
    """Variable writes with a parallel Foreach anywhere above them."""
    by_name = {node.name: node for node in nodes}
    found: list[ActionProblem] = []
    for node in nodes:
        if _kind(node.action) not in _VARIABLE_WRITES:
            continue
        loops = [
            by_name[parent].path
            for parent in node.parents
            if parent in by_name and _runs_in_parallel(by_name[parent].action)
        ]
        if not loops:
            continue
        variable = fields.text(fields.mapping(node.action.get("inputs")), "name") or "?"
        if len(loops) == 1:
            where = f"{loops[0]}, a Foreach that runs in parallel"
        else:
            where = f"{', '.join(loops)}, Foreach loops that run in parallel"
        message = (
            f"{node.path} writes variable {variable!r} inside {where}, so a write can be "
            "lost: set runtimeConfiguration.concurrency.repetitions to 1 on every loop on "
            "the way down"
        )
        rule = "variable-write-in-parallel-loop"
        found.append(ActionProblem("warning", rule, message, node.keys, True))
    return found


def _runs_in_parallel(action: Mapping[str, Any]) -> bool:
    """A Foreach runs 20 passes at a time unless set to 1, or to Sequential."""
    if _kind(action) != "foreach":
        return False
    options = util.ascii_lower(fields.text(action, "operationOptions"))
    if "sequential" in (option.strip() for option in options.split(",")):
        return False
    configuration = action.get("runtimeConfiguration")
    concurrency = fields.mapping(configuration).get("concurrency")
    repetitions = fields.mapping(concurrency).get("repetitions")
    if any(_templated(value) for value in (configuration, concurrency, repetitions)):
        return False
    return repetitions != 1


# item() outside an iteration ---------------------------------------------------------


def _iteration_problems(nodes: Sequence[ActionNode]) -> list[ActionProblem]:
    """``item()`` where nothing binds it, and ``items('X')`` with no Foreach X around it,
    each placed at the first value saying it."""
    by_name = {node.name: node for node in nodes}
    found: list[ActionProblem] = []
    for node in nodes:
        loops = {
            parent
            for parent in node.parents
            if parent in by_name and _kind(by_name[parent].action) == "foreach"
        }
        per_item = _PER_ITEM.get(_kind(node.action), ())
        said: set[str] = set()
        for keys, text in _own_strings(node.action):
            evaluated_per_item = len(keys) > 1 and keys[0] == "inputs" and keys[1] in per_item
            for problem in _unbound(text, loops, item_bound=bool(loops) or evaluated_per_item):
                if problem in said:
                    continue
                said.add(problem)
                message = f"{node.path} {problem}"
                place = (*node.keys, *keys)
                found.append(
                    ActionProblem("error", "item-outside-iteration", message, place, False)
                )
    return found


def _own_strings(action: Mapping[str, Any]) -> Iterator[tuple[tuple[str | int, ...], str]]:
    """Each string among the action's own values (not its nested actions, nor its notes),
    with the keys leading to it."""
    for key, value in action.items():
        if key not in _NOT_OWN:
            yield from _strings(value, (key,))


def _strings(
    value: Any, keys: tuple[str | int, ...]
) -> Iterator[tuple[tuple[str | int, ...], str]]:
    if isinstance(value, str):
        yield keys, value
    elif isinstance(value, Mapping):
        for key, item in value.items():
            yield from _strings(item, (*keys, key))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _strings(item, (*keys, index))


def _unbound(text: str, loops: set[str], *, item_bound: bool) -> list[str]:
    """What ``text``'s expressions say of ``item()`` and ``items('X')`` that nothing binds."""
    said = []
    for call in _calls(text):
        name = util.ascii_lower(call.name)
        if name == "item" and not item_bound:
            said.append(
                "uses item() outside a Foreach, a Filter array's where or a Select's "
                "select, where it is null when the workflow runs"
            )
        elif name == "items" and call.arguments and isinstance(call.arguments[0], Literal):
            loop = call.arguments[0].value
            if loop not in loops and not _templated(loop):
                said.append(f"uses items({loop!r}), but no Foreach of that name encloses it")
    return said


def _calls(text: str) -> Iterator[Call]:
    """Every function call in the expressions ``text`` holds; one that cannot be read is
    the expression check's to report."""
    try:
        nodes = [parse(part) for is_one, part in segments(text) if is_one]
    except ExpressionError:
        return
    for node in nodes:
        yield from calls_in(node)
