"""Running a workflow definition offline, to see what its expressions produce.

Each collection of actions runs in ``runAfter`` order, an action whose ``runAfter`` is not
met is Skipped, and containers run their branches (If, Switch), loops (Foreach, Until)
and scopes. Compose, Parse JSON, Filter array, Select, Wait, Terminate and the variable
actions are modelled. Anything that would reach the network (Http, ApiConnection, a
Workflow call) needs a mock: the result it gives instead, which may say it Failed, so a
failure handler's own expressions get run too. Any action can be mocked, whatever its
type. Loops run one pass at a time, so the variable races a parallel Foreach can have
are not reproduced (``check`` warns of those).

The actions in a branch not taken (an If's other branch, a Switch's other cases), and
everything inside a Skipped action, are Skipped too, as Azure's run history shows them,
so an expression can read them. They are not steps, since they never ran.

A collection Fails when one of its actions Failed or TimedOut and no action ran after
that failure to handle it; otherwise it Succeeds. The run's status is its top level's,
or what a Terminate says.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from libre_devops_helpers.core import fields, util
from libre_devops_helpers.microsoft.logicapps.document import WorkflowDocument, action_nodes
from libre_devops_helpers.microsoft.logicapps.evaluation import EvaluationError, Evaluator

STATUSES = ("Succeeded", "Failed", "Skipped", "TimedOut")
_FAILED = ("failed", "timedout")
_DEFAULTS: dict[str, Any] = {
    "array": [],
    "boolean": False,
    "float": 0.0,
    "integer": 0,
    "object": {},
    "string": "",
}

Result = dict[str, Any]


@dataclass(frozen=True)
class Step:
    """One action as it ran, in the order each finished: a loop's actions once a pass."""

    action: str  # its path through its containers
    type: str
    status: str
    inputs: Any
    outputs: Any


@dataclass(frozen=True)
class Simulation:
    """A whole offline run: the workflow, how it ended, and every step."""

    workflow: str | None
    status: str
    steps: tuple[Step, ...]


def simulate(
    document: WorkflowDocument,
    *,
    trigger: Any = None,
    parameters: Mapping[str, Any] | None = None,
    mocks: Mapping[str, Sequence[Mapping[str, Any]]] | None = None,
    now: datetime | None = None,
) -> Simulation:
    """Run ``document`` offline and return every step.

    ``trigger`` is the trigger body; ``parameters`` override the definition's own values
    (see ``parameter_values``); ``mocks`` give, by action name, the results that action
    returns instead of running, one per run of it (the last repeats). A result is
    ``{"status": ..., "outputs": ...}``; status defaults to Succeeded. ``now`` is what
    ``utcNow()`` gives. Raises ``EvaluationError`` on the first expression the engine
    would fail on.
    """
    unknown = sorted(set(mocks or {}) - _action_names(document.actions))
    if unknown:
        raise EvaluationError(f"a mock for an action the definition does not have: {unknown}")
    values = {**parameter_values(document), **(parameters or {})}
    evaluator = Evaluator(trigger=trigger, parameters=values, now=now, workflow_name=document.name)
    runner = _Runner(evaluator, mocks or {})
    try:
        status = runner.collection(document.actions, "")
    except _Terminated as stop:
        status = stop.status
    return Simulation(document.name, status, tuple(runner.steps))


def parameter_values(document: WorkflowDocument) -> dict[str, Any]:
    """Each parameter's value as a run sees it: the wrapper's value, else the default."""
    values: dict[str, Any] = {}
    for name, declared in (document.declarations or {}).items():
        declaration = fields.mapping(declared)
        if "defaultValue" in declaration:
            values[name] = declaration["defaultValue"]
    for name, entry in (document.parameter_values or {}).items():
        if isinstance(entry, Mapping) and "value" in entry:
            values[name] = entry["value"]
    return values


def _action_names(actions: Mapping[str, Any]) -> set[str]:
    return {node.name for node in action_nodes(actions)}


class _Terminated(Exception):
    """A Terminate action ran: the whole run stops, with its status."""

    def __init__(self, status: str) -> None:
        super().__init__(status)
        self.status = status


class _Runner:
    """Runs collections of actions, keeping each result for later expressions to read."""

    def __init__(
        self, evaluator: Evaluator, mocks: Mapping[str, Sequence[Mapping[str, Any]]]
    ) -> None:
        self.evaluator = evaluator
        self.mocks = mocks
        self.calls: dict[str, int] = {}
        self.steps: list[Step] = []
        self.handlers: dict[str, Callable[[str, str, Mapping[str, Any]], Result]] = {
            "compose": self._compose,
            "parsejson": self._parse_json,
            "query": self._query,
            "select": self._select,
            "wait": lambda name, path, action: {"status": "Succeeded"},
            "terminate": self._terminate,
            "if": self._if,
            "switch": self._switch,
            "scope": self._scope,
            "foreach": self._foreach,
            "until": self._until,
            "initializevariable": self._initialize,
            "setvariable": self._set,
            "appendtoarrayvariable": self._append_to_array,
            "appendtostringvariable": self._append_to_string,
            "incrementvariable": lambda name, path, action: self._step_by(action, 1),
            "decrementvariable": lambda name, path, action: self._step_by(action, -1),
        }

    def collection(self, actions: Any, prefix: str, owner: str | None = None) -> str:
        """Run one collection in runAfter order, and say whether it Succeeded or Failed.
        ``owner`` is the container it belongs to, whose ``result()`` then lists it."""
        members = {
            name: action
            for name, action in fields.mapping(actions).items()
            if isinstance(action, Mapping)
        }
        if owner is not None:
            held = self.evaluator.scopes.get(owner, [])
            self.evaluator.scopes[owner] = list(dict.fromkeys([*held, *members]))
        for name in _order(members):
            path = f"{prefix}/{name}" if prefix else name
            action = members[name]
            if self._ready(action, members):
                self._run(name, path, action)
            else:
                self._record(name, path, action, {"status": "Skipped"})
                self._skip_inside(action)
        return _outcome(members, self.evaluator.results)

    def _skip_all(self, actions: Any) -> None:
        """Record each action of a collection that will not run, and everything inside it, as
        Skipped, with no inputs or outputs.

        Azure's run history shows these actions as Skipped, and an expression can read them,
        so a failure handler that reads how every step ended does not stop on one. A result
        an action already has (from an earlier pass of a loop) is kept. They are not added
        to the steps, as they never ran."""
        for name, action in fields.mapping(actions).items():
            if not isinstance(action, Mapping):
                continue
            if name not in self.evaluator.results:
                self.evaluator.results[name] = {"name": name, "status": "Skipped"}
            self._skip_inside(action)

    def _skip_inside(self, action: Mapping[str, Any]) -> None:
        """Record everything an action that will not run holds as Skipped: the actions of a
        Scope, Foreach or Until, both branches of an If, every case and a Switch's default."""
        self._skip_all(action.get("actions"))
        self._skip_all(fields.mapping(action.get("else")).get("actions"))
        self._skip_all(fields.mapping(action.get("default")).get("actions"))
        for case in fields.mapping(action.get("cases")).values():
            if isinstance(case, Mapping):
                self._skip_all(case.get("actions"))

    def _ready(self, action: Mapping[str, Any], members: Mapping[str, Any]) -> bool:
        for before, allowed in fields.mapping(action.get("runAfter")).items():
            if before not in members:
                continue
            status = util.ascii_lower(self.evaluator.results[before]["status"])
            if status not in [util.ascii_lower(str(item)) for item in fields.items(allowed)]:
                return False
        return True

    def _run(self, name: str, path: str, action: Mapping[str, Any]) -> None:
        kind = fields.text(action, "type")
        handler = self._mocked if name in self.mocks else self.handlers.get(util.ascii_lower(kind))
        if handler is None:
            raise EvaluationError(
                f"a {kind or 'typeless'} action cannot run offline",
                hint=f"give {name} a mock result",
                action=path,
            )
        try:
            result = handler(name, path, action)
        except EvaluationError as exc:
            if exc.action is not None:
                raise
            raise EvaluationError(str(exc), hint=exc.hint, action=path) from None
        self._record(name, path, action, result)
        if util.ascii_lower(kind) == "terminate" and name not in self.mocks:
            run_status = fields.mapping(result.get("inputs")).get("runStatus")
            raise _Terminated(str(run_status or "Failed"))

    def _record(self, name: str, path: str, action: Mapping[str, Any], result: Result) -> None:
        self.evaluator.results[name] = {"name": name, **result}
        self.steps.append(
            Step(
                path,
                fields.text(action, "type"),
                result["status"],
                result.get("inputs"),
                result.get("outputs"),
            )
        )

    # Actions given their result ------------------------------------------------------

    def _mocked(self, name: str, path: str, action: Mapping[str, Any]) -> Result:
        inputs = action.get("inputs")
        if util.ascii_lower(fields.text(action, "type")).startswith("apiconnection"):
            # The host is the connection's wiring, not content: leave it unevaluated.
            inputs = {key: value for key, value in fields.mapping(inputs).items() if key != "host"}
        evaluated = self.evaluator.value(inputs)
        results = self.mocks[name]
        index = self.calls.get(name, 0)
        self.calls[name] = index + 1
        mock = results[min(index, len(results) - 1)]
        result: Result = {"status": _status(mock.get("status", "Succeeded")), "inputs": evaluated}
        if "outputs" in mock:
            result["outputs"] = mock["outputs"]
        return result

    # Data actions -------------------------------------------------------------------

    def _compose(self, name: str, path: str, action: Mapping[str, Any]) -> Result:
        value = self.evaluator.value(action.get("inputs"))
        return {"status": "Succeeded", "inputs": value, "outputs": value}

    def _parse_json(self, name: str, path: str, action: Mapping[str, Any]) -> Result:
        content = self.evaluator.value(fields.mapping(action.get("inputs")).get("content"))
        if isinstance(content, str):
            try:
                content = json.loads(content)
            except ValueError as exc:
                raise EvaluationError(f"Parse JSON content is not JSON: {exc}") from None
        return {"status": "Succeeded", "inputs": content, "outputs": {"body": content}}

    def _query(self, name: str, path: str, action: Mapping[str, Any]) -> Result:
        inputs = fields.mapping(action.get("inputs"))
        kept = [item for item in self._source(inputs) if self._keeps(inputs.get("where"), item)]
        return {"status": "Succeeded", "outputs": {"body": kept}}

    def _keeps(self, where: Any, item: Any) -> bool:
        self.evaluator.items.append((None, item))
        try:
            return self.evaluator.condition(where)
        finally:
            self.evaluator.items.pop()

    def _select(self, name: str, path: str, action: Mapping[str, Any]) -> Result:
        inputs = fields.mapping(action.get("inputs"))
        projected = []
        for item in self._source(inputs):
            self.evaluator.items.append((None, item))
            try:
                projected.append(self.evaluator.value(inputs.get("select")))
            finally:
                self.evaluator.items.pop()
        return {"status": "Succeeded", "outputs": {"body": projected}}

    def _source(self, inputs: Mapping[str, Any]) -> list[Any]:
        source = self.evaluator.value(inputs.get("from"))
        if not isinstance(source, list):
            raise EvaluationError(f"from is not an array: {source!r}")
        return source

    def _terminate(self, name: str, path: str, action: Mapping[str, Any]) -> Result:
        return {"status": "Succeeded", "inputs": self.evaluator.value(action.get("inputs") or {})}

    # Containers ---------------------------------------------------------------------

    def _if(self, name: str, path: str, action: Mapping[str, Any]) -> Result:
        then = action.get("actions")
        otherwise = fields.mapping(action.get("else")).get("actions")
        if self.evaluator.condition(action.get("expression")):
            branch, not_taken = then, otherwise
        else:
            branch, not_taken = otherwise, then
        self._skip_all(not_taken)
        return {"status": self.collection(branch, path, name)}

    def _switch(self, name: str, path: str, action: Mapping[str, Any]) -> Result:
        """The first case the expression's value equals runs, else the default; every other
        case, and the default when a case matched, is Skipped."""
        chosen = self.evaluator.value(action.get("expression"))
        default = fields.mapping(action.get("default")).get("actions")
        branch = default
        matched = False
        for case in fields.mapping(action.get("cases")).values():
            if not isinstance(case, Mapping):
                continue
            if not matched and case.get("case") == chosen:
                branch, matched = case.get("actions"), True
            else:
                self._skip_all(case.get("actions"))
        if matched:
            self._skip_all(default)
        return {"status": self.collection(branch, path, name)}

    def _scope(self, name: str, path: str, action: Mapping[str, Any]) -> Result:
        return {"status": self.collection(action.get("actions"), path, name)}

    def _foreach(self, name: str, path: str, action: Mapping[str, Any]) -> Result:
        items = self.evaluator.value(action.get("foreach"))
        if not isinstance(items, list):
            raise EvaluationError(f"foreach is not an array: {items!r}")
        status = "Succeeded"
        for item in items:
            self.evaluator.items.append((name, item))
            try:
                if self.collection(action.get("actions"), path, name) == "Failed":
                    status = "Failed"
            finally:
                self.evaluator.items.pop()
        return {"status": status}

    def _until(self, name: str, path: str, action: Mapping[str, Any]) -> Result:
        count = self.evaluator.value(fields.mapping(action.get("limit")).get("count"))
        if not isinstance(count, int) or isinstance(count, bool) or count < 1:
            raise EvaluationError(f"limit.count is not a positive whole number: {count!r}")
        status = "Succeeded"
        for index in range(count):
            self.evaluator.iterations[name] = index
            status = self.collection(action.get("actions"), path, name)
            if self.evaluator.condition(action.get("expression")):
                break
        del self.evaluator.iterations[name]
        return {"status": status}

    # Variables ----------------------------------------------------------------------

    def _initialize(self, name: str, path: str, action: Mapping[str, Any]) -> Result:
        declared = fields.items(fields.mapping(action.get("inputs")).get("variables"))
        for variable in declared:
            entry = fields.mapping(variable)
            kind = util.ascii_lower(fields.text(entry, "type"))
            if "value" in entry:
                value = self.evaluator.value(entry["value"])
            else:
                value = json.loads(json.dumps(_DEFAULTS.get(kind)))  # a fresh copy each time
            self.evaluator.variables[fields.text(entry, "name")] = value
        return {"status": "Succeeded"}

    def _variable(self, action: Mapping[str, Any]) -> tuple[str, Any]:
        """The variable an action writes, which must be initialised, and its new value."""
        inputs = fields.mapping(action.get("inputs"))
        variable = fields.text(inputs, "name")
        if variable not in self.evaluator.variables:
            raise EvaluationError(f"variable {variable!r} is written before it is initialised")
        return variable, self.evaluator.value(inputs.get("value"))

    def _set(self, name: str, path: str, action: Mapping[str, Any]) -> Result:
        variable, value = self._variable(action)
        self.evaluator.variables[variable] = value
        return {"status": "Succeeded", "inputs": {"name": variable, "value": value}}

    def _append_to_array(self, name: str, path: str, action: Mapping[str, Any]) -> Result:
        variable, value = self._variable(action)
        current = self.evaluator.variables[variable]
        if not isinstance(current, list):
            raise EvaluationError(f"variable {variable!r} is not an array: {current!r}")
        current.append(value)
        return {"status": "Succeeded", "inputs": {"name": variable, "value": value}}

    def _append_to_string(self, name: str, path: str, action: Mapping[str, Any]) -> Result:
        variable, value = self._variable(action)
        current = self.evaluator.variables[variable]
        if not isinstance(current, str) or not isinstance(value, str):
            raise EvaluationError(f"appending {value!r} to variable {variable!r}: {current!r}")
        self.evaluator.variables[variable] = current + value
        return {"status": "Succeeded", "inputs": {"name": variable, "value": value}}

    def _step_by(self, action: Mapping[str, Any], sign: int) -> Result:
        inputs = fields.mapping(action.get("inputs"))
        variable = fields.text(inputs, "name")
        if variable not in self.evaluator.variables:
            raise EvaluationError(f"variable {variable!r} is written before it is initialised")
        step = self.evaluator.value(inputs.get("value", 1))
        current = self.evaluator.variables[variable]
        if not all(isinstance(item, int | float) for item in (current, step)):
            raise EvaluationError(f"variable {variable!r} ({current!r}) stepped by {step!r}")
        self.evaluator.variables[variable] = current + sign * step
        return {"status": "Succeeded", "inputs": {"name": variable, "value": step}}


def _order(members: Mapping[str, Mapping[str, Any]]) -> list[str]:
    """The collection's names in an order that runs each after what it names, ties kept
    in declaration order."""
    done: list[str] = []
    while len(done) < len(members):
        ready = [
            name
            for name, action in members.items()
            if name not in done
            and all(
                before in done or before not in members
                for before in fields.mapping(action.get("runAfter"))
            )
        ]
        if not ready:
            waiting = sorted(set(members) - set(done))
            raise EvaluationError(f"these actions run after each other in a cycle: {waiting}")
        done.extend(ready)
    return done


def _outcome(members: Mapping[str, Mapping[str, Any]], results: Mapping[str, Result]) -> str:
    """Failed when an action Failed or TimedOut and nothing ran after it to handle it."""
    for name in members:
        status = util.ascii_lower(results[name]["status"])
        if status in _FAILED and not _handled(name, status, members, results):
            return "Failed"
    return "Succeeded"


def _handled(
    failed: str,
    status: str,
    members: Mapping[str, Mapping[str, Any]],
    results: Mapping[str, Result],
) -> bool:
    for name, action in members.items():
        allowed = fields.items(fields.mapping(action.get("runAfter")).get(failed))
        ran = results[name]["status"] != "Skipped"
        if ran and status in [util.ascii_lower(str(item)) for item in allowed]:
            return True
    return False


def _status(value: Any) -> str:
    for status in STATUSES:
        if util.ascii_lower(str(value)) == util.ascii_lower(status):
            return status
    raise EvaluationError(f"a mock's status is one of {', '.join(STATUSES)}, not {value!r}")
