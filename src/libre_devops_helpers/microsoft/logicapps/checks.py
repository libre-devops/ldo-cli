"""Offline checks on workflow definitions, against the contract Azure enforces.

These are not matters of taste; each is something the resource provider rejects, or
that deploys cleanly and fails when the workflow runs:

- Every declared parameter needs a value by deploy time, or the engine returns
  ``InvalidTemplate`` ("The value for the workflow parameter ... is not provided").
  ``$connections`` is the exception a deployment tool generates. SecureString and
  SecureObject should arrive as inputs, so a secret never lands in the definition.
- A connection is referenced by an arbitrary key, and that key has to match the one
  wired at deploy time; nothing checks it until a run fails.
- A native Workflow dispatch action's target is checked when the caller is written
  (``NestedWorkflowNotFound``), so a caller deploys after the workflow it calls.
- The actions themselves, however nested: ``runAfter`` levels, the inputs each control
  and data type needs, variable writes under a parallel Foreach and ``item()`` where
  nothing binds it. Those rules are in ``action_checks``.
- An expression Azure cannot read, or one calling a function the language does not
  have, is refused when the workflow is saved (``InvalidTemplate``); each is placed at
  its line in the file.
- Given a schema (``wdl.schema()``), the definition is checked against it, each problem
  placed at its line in the file. A value a Terraform template has yet to fill in is
  passed over, as nothing can be said of it until it is.

Nothing here touches the network.
"""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from libre_devops_helpers.core import field_paths, fields, json_schema, json_text
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.microsoft.logicapps import action_checks, expressions
from libre_devops_helpers.microsoft.logicapps.document import (
    TOKEN_MARK,
    WorkflowDocument,
    action_nodes,
    token_safe_json,
)

SECURE_TYPES = frozenset({"SecureString", "SecureObject"})
CONNECTIONS = "$connections"
_REFERENCE = re.compile(r"\$connections'\)\[\s*'([^']+)'\s*\]")


@dataclass(frozen=True)
class ParameterStatus:
    """Whether one declared parameter will have a value at deploy time, and from where."""

    workflow: str | None
    name: str
    type: str | None
    secure: bool
    satisfied: bool
    satisfied_by: str  # generated, supplied, default, wrapper, or none
    reason: str
    source: str


@dataclass(frozen=True)
class Finding:
    """Something wrong with a definition: an error Azure rejects, or a warning. A
    problem with one value is placed at its ``line`` and ``column`` in the file (from 1);
    one with the definition as a whole has neither."""

    workflow: str | None
    severity: str  # error or warning
    rule: str
    message: str
    source: str
    line: int | None = None
    column: int | None = None


@dataclass(frozen=True)
class Connection:
    """A managed API connection a wrapper resolves, and how it authenticates."""

    workflow: str | None
    key: str
    connection_name: str
    connection_id: str | None
    managed_api_id: str | None
    authentication: str | None
    source: str

    @property
    def managed_identity(self) -> bool:
        """Whether the connection signs in as the Logic App's managed identity."""
        return self.authentication == "ManagedServiceIdentity"


@dataclass(frozen=True)
class ConnectionReference:
    """A ``$connections`` key the definition uses, where, and whether it is wired.

    ``wired`` is None for a bare definition: it carries no values, so whether the key
    resolves cannot be known from the file, and False would claim a fault not shown.
    """

    workflow: str | None
    key: str
    used_by: tuple[str, ...]
    wired: bool | None
    source: str


@dataclass(frozen=True)
class DeployStep:
    """A workflow's place in the deploy order: tier 0 first, then 1, and so on."""

    workflow: str
    tier: int
    depends_on: tuple[str, ...]
    source: str


@dataclass(frozen=True)
class Difference:
    """One JSON path where two definitions differ."""

    path: str
    change: str  # changed, added (only in the second) or missing (only in the first)
    reference: Any
    difference: Any


def parameter_status(
    document: WorkflowDocument, supplied: Sequence[str] = ()
) -> list[ParameterStatus]:
    """One record per declared parameter: satisfied, and by which source.

    A parameter is satisfied by being ``$connections`` (generated), by a name passed in
    ``supplied`` (a deployment tool's own parameters input), by a ``defaultValue``, or by
    a value in the wrapper (never for a secure type, nor for a bare definition, whose
    ``parameters`` block is its declarations).
    """
    declarations = document.declarations or {}
    values = document.parameter_values or {}
    found = []
    for name, declared in declarations.items():
        declaration = fields.mapping(declared)
        kind = declaration.get("type") if isinstance(declaration.get("type"), str) else None
        secure = kind in SECURE_TYPES
        in_wrapper = name in values
        if name == CONNECTIONS:
            verdict = (
                True,
                "generated",
                "generated by the deployment tool from its connections input",
            )
        elif name in supplied:
            verdict = (True, "supplied", "supplied out of band as a deployment tool input")
        elif "defaultValue" in declaration:
            verdict = (True, "default", "the declaration carries a defaultValue")
        elif in_wrapper and not secure:
            verdict = (True, "wrapper", f"the {document.shape} wrapper carries a value")
        elif in_wrapper and secure:
            verdict = (
                False,
                "none",
                "secure type: the wrapper's value is ignored on purpose; supply it as an input "
                "so the secret stays out of the definition",
            )
        elif document.shape == "bare":
            verdict = (
                False,
                "none",
                "no defaultValue, and a bare definition has no wrapper values",
            )
        else:
            verdict = (
                False,
                "none",
                f"no defaultValue, and the {document.shape} wrapper has no value",
            )
        satisfied, satisfied_by, reason = verdict
        found.append(
            ParameterStatus(
                document.name, name, kind, secure, satisfied, satisfied_by, reason, document.source
            )
        )
    return found


def check(
    document: WorkflowDocument,
    *,
    supplied: Sequence[str] = (),
    connections: Sequence[str] = (),
    callback_trigger: str | None = None,
    schema: json_schema.Schema | None = None,
) -> list[Finding]:
    """Every offline finding for ``document``, errors first; with a ``schema``, what the
    definition breaks of it too (``schema_findings``).

    Errors (the deploy is rejected): a parameter with no value; a supplied parameter the
    definition does not declare; connections wired to a definition without a
    ``$connections`` declaration; a callback trigger the definition does not have; an
    action whose ``runAfter`` names itself or an action at another level; a control or
    data action missing what its type needs; ``item()`` or ``items()`` where no loop
    binds it; an expression Azure cannot read. Warnings (it deploys, then surprises you):
    no triggers; no actions; a ``$connections`` declaration with nothing wired to it; a
    variable written inside a parallel Foreach; a deprecated function.
    """
    found = [
        *_parameter_findings(document, supplied),
        *_connection_findings(document, connections),
        *_shape_findings(document, callback_trigger),
    ]
    findings = [
        Finding(document.name, severity, rule, message, document.source)
        for severity, rule, message in found
    ]
    findings += action_findings(document)
    findings += expression_findings(document)
    if schema is not None:
        findings += schema_findings(document, schema)
    return sorted(findings, key=lambda finding: finding.severity != "error")


# Where the definition sits in a file of each shape.
_DEFINITION_AT: dict[str, tuple[str, ...]] = {
    "bare": (),
    "code-view": ("definition",),
    "arm": ("properties", "definition"),
}


def schema_findings(document: WorkflowDocument, schema: json_schema.Schema) -> list[Finding]:
    """What the definition breaks of ``schema``, each problem placed at the line and
    column of the value (or key) at fault in the file as written. A message names the
    value by its path in the definition. A value a Terraform template has yet to fill in
    is passed over."""
    places = _places(document.text)
    at = _DEFINITION_AT[document.shape]
    found = []
    for problem in schema.check(document.definition):
        if _holds_token(document.definition, problem.path):
            continue
        line, column = _place(places, (*at, *problem.path), problem.key)
        found.append(
            Finding(
                document.name,
                problem.severity,
                problem.rule,
                problem.message,
                document.source,
                line,
                column,
            )
        )
    return found


def action_findings(document: WorkflowDocument) -> list[Finding]:
    """What is wrong with the definition's actions, however nested
    (``action_checks.problems``), each placed at the action, the ``runAfter`` entry or the
    value at fault in the file as written."""
    found = action_checks.problems(document.actions)
    if not found:
        return []
    places = _places(document.text)
    at = (*_DEFINITION_AT[document.shape], "actions")
    findings = []
    for problem in found:
        line, column = _place(places, (*at, *problem.path), problem.key)
        findings.append(
            Finding(
                document.name,
                problem.severity,
                problem.rule,
                problem.message,
                document.source,
                line,
                column,
            )
        )
    return findings


def expression_findings(document: WorkflowDocument) -> list[Finding]:
    """What Azure would refuse of the expressions in the definition's triggers, actions and
    outputs (``expressions.problems``): one it cannot read, a function the language does
    not have. Each is placed at its value in the file as written, and named by its path in
    the definition. An action's description and metadata are notes, not evaluated, so are
    passed over."""
    found = [
        (path, problem)
        for path, text in _expression_values(document.definition)
        for problem in expressions.problems(text)
    ]
    if not found:
        return []
    places = _places(document.text)
    at = _DEFINITION_AT[document.shape]
    findings = []
    for path, problem in found:
        line, column = _place(places, (*at, *path), False)
        message = f"{_subject(path)}: {problem.message}"
        findings.append(
            Finding(
                document.name,
                problem.severity,
                problem.rule,
                message,
                document.source,
                line,
                column,
            )
        )
    return findings


_Path = tuple[str | int, ...]


def _expression_values(definition: Mapping[str, Any]) -> Iterator[tuple[_Path, str]]:
    """Each string in the triggers, actions and outputs that holds an expression, with its
    path in the definition."""
    for section in ("triggers", "actions"):
        if isinstance(definition.get(section), dict):
            yield from _steps(definition[section], (section,))
    yield from _strings(definition.get("outputs"), ("outputs",))


def _steps(steps: dict[str, Any], path: _Path) -> Iterator[tuple[_Path, str]]:
    """The expressions of each trigger or action in ``steps``, and of the actions inside
    a loop, a condition and its else, a switch's cases and default, and a scope."""
    for name, step in steps.items():
        if not isinstance(step, dict):
            continue
        for key, value in step.items():
            place = (*path, name, key)
            if key in ("description", "metadata"):
                continue
            if key in ("else", "default"):
                yield from _branch(value, place)
            elif key == "cases" and isinstance(value, dict):
                for case, branch in value.items():
                    yield from _branch(branch, (*place, case))
            elif key == "actions" and isinstance(value, dict):
                yield from _steps(value, place)
            else:
                yield from _strings(value, place)


def _branch(branch: Any, path: _Path) -> Iterator[tuple[_Path, str]]:
    if not isinstance(branch, dict):
        return
    for key, value in branch.items():
        if key == "actions" and isinstance(value, dict):
            yield from _steps(value, (*path, key))
        else:
            yield from _strings(value, (*path, key))


def _strings(value: Any, path: _Path) -> Iterator[tuple[_Path, str]]:
    if isinstance(value, str):
        if expressions.is_expression(value):
            yield path, value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _strings(item, (*path, key))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _strings(item, (*path, index))


def _subject(path: _Path) -> str:
    """The path to a value in the definition, written as the get commands read one."""
    written = ""
    for step in path:
        written = (
            f"{written}[{step}]" if isinstance(step, int) else field_paths.key_path(written, step)
        )
    return written


def _places(text: str) -> json_text.Places | None:
    """Where each value of a file is, its template tokens blanked where they stand; None
    when that is not JSON (a token across lines inside a string)."""
    try:
        return json_text.Places(token_safe_json(text, same_length=True))
    except ValueError:
        return None


def _place(
    places: json_text.Places | None, path: tuple[str | int, ...], key: bool
) -> tuple[int | None, int | None]:
    if places is None:
        return None, None
    try:
        return places.at(path, key=key)
    except KeyError:
        return None, None


def _holds_token(definition: Any, path: tuple[str | int, ...]) -> bool:
    """Whether the value at ``path``, or a key on the way to it, is a Terraform token."""
    node = definition
    for step in path:
        if isinstance(step, str) and TOKEN_MARK in step:
            return True
        try:
            node = node[step]
        except (KeyError, IndexError, TypeError):
            return False
    return isinstance(node, str) and TOKEN_MARK in node


# Each rule gives (severity, rule, message); ``check`` puts the document's name on them.
_Found = tuple[str, str, str]


def _parameter_findings(document: WorkflowDocument, supplied: Sequence[str]) -> list[_Found]:
    """Parameters with no value, and values for parameters the definition never declares."""
    found = [
        (
            "error",
            "parameter-has-no-value",
            f"parameter {status.name!r} ({status.type}) has no value: {status.reason}",
        )
        for status in parameter_status(document, supplied)
        if not status.satisfied
    ]
    declared = set(document.declarations or {})
    found += [
        (
            "error",
            "supplied-parameter-not-declared",
            f"parameter {name!r} is supplied but not declared: the definition is the "
            "contract, and values only fill it",
        )
        for name in supplied
        if name not in declared
    ]
    return found


def _connection_findings(document: WorkflowDocument, connections: Sequence[str]) -> list[_Found]:
    """Connections wired with nowhere to go, or a ``$connections`` with nothing wired."""
    declared = CONNECTIONS in set(document.declarations or {})
    if connections and not declared:
        message = (
            f"{len(connections)} connection(s) are wired, but the definition declares no "
            "$connections parameter"
        )
        return [("error", "connections-not-declared", message)]
    if not connections and declared:
        message = "the definition declares $connections, but no connections are wired to it"
        return [("warning", "connections-unwired", message)]
    return []


def _shape_findings(document: WorkflowDocument, callback_trigger: str | None) -> list[_Found]:
    """No triggers, a callback trigger that is not there, or no actions."""
    found: list[_Found] = []
    triggers = list(document.triggers)
    if not triggers:
        found.append(
            ("warning", "no-trigger", "the definition has no triggers, so nothing can start it")
        )
    if callback_trigger is not None and callback_trigger not in triggers:
        found.append(
            (
                "error",
                "callback-trigger-not-found",
                f"callback trigger {callback_trigger!r} is not in the definition "
                f"(triggers: {', '.join(triggers) or 'none'})",
            )
        )
    if not document.actions:
        found.append(
            (
                "warning",
                "no-actions",
                "the definition has no actions, so it does nothing when it runs",
            )
        )
    return found


def connections_of(document: WorkflowDocument) -> list[Connection]:
    """The connections a wrapper resolves; none for a bare definition, which holds none."""
    entry = (document.parameter_values or {}).get(CONNECTIONS)
    value = entry.get("value") if isinstance(entry, Mapping) else None
    if not isinstance(value, Mapping):
        return []
    found = []
    for key, entry in value.items():
        detail = fields.mapping(entry)
        properties = fields.mapping(detail.get("connectionProperties"))
        kind = fields.mapping(properties.get("authentication")).get("type")
        found.append(
            Connection(
                workflow=document.name,
                key=key,
                connection_name=str(detail.get("connectionName") or key),
                connection_id=detail.get("connectionId"),
                managed_api_id=detail.get("id"),
                authentication=kind,
                source=document.source,
            )
        )
    return found


def connection_references(document: WorkflowDocument) -> list[ConnectionReference]:
    """Each ``$connections`` key the definition uses, from triggers and nested actions.

    Triggers count: a Sentinel incident trigger reaches for a connection key exactly as an
    action does.
    """
    wired: set[str] | None = None
    if document.shape != "bare" and document.parameter_values is not None:
        entry = document.parameter_values.get(CONNECTIONS)
        value = entry.get("value") if isinstance(entry, Mapping) else None
        if isinstance(value, Mapping):
            wired = set(value)
    nodes = [(f"triggers/{name}", trigger) for name, trigger in document.triggers.items()]
    nodes += [(node.path, node.action) for node in action_nodes(document.actions)]
    usage: dict[str, list[str]] = {}
    for path, node in nodes:
        inputs = node.get("inputs") if isinstance(node, Mapping) else None
        if inputs is None:
            continue
        for key in _REFERENCE.findall(json.dumps(inputs)):
            users = usage.setdefault(key, [])
            if path not in users:
                users.append(path)
    return [
        ConnectionReference(
            document.name,
            key,
            tuple(users),
            None if wired is None else key in wired,
            document.source,
        )
        for key, users in usage.items()
    ]


def deploy_order(documents: Iterable[WorkflowDocument]) -> list[DeployStep]:
    """The order a set of workflows must deploy in, from their dispatch actions.

    Only a native Workflow dispatch action makes a dependency, since only its target is
    resolved when the caller is written: a workflow that merely names a sibling (a
    watchdog listing what it watches) does not. Tier 0 dispatches to nothing in the set;
    each other workflow is one tier above the highest it calls. A cycle is an error.
    """
    by_name: dict[str, WorkflowDocument] = {}
    for document in documents:
        name = document.name or document.source
        if name in by_name:
            raise InputError(f"two definitions are both called {name!r}")
        by_name[name] = document
    depends: dict[str, tuple[str, ...]] = {}
    for name, document in by_name.items():
        targets = []
        for node in action_nodes(document.actions):
            if node.action.get("type") != "Workflow":
                continue
            workflow = ((node.action.get("inputs") or {}).get("host") or {}).get("workflow") or {}
            if isinstance(workflow, Mapping) and isinstance(workflow.get("id"), str):
                targets.append(workflow["id"].lower())
        depends[name] = tuple(
            sibling
            for sibling in by_name
            if sibling != name
            and any(target.endswith(f"/workflows/{sibling.lower()}") for target in targets)
        )
    tiers: dict[str, int] = {}
    remaining = list(by_name)
    tier = 0
    while remaining:
        ready = [name for name in remaining if all(dep in tiers for dep in depends[name])]
        if not ready:
            raise InputError(
                "no deploy order exists: these workflows dispatch to each other in a cycle: "
                + ", ".join(sorted(remaining))
            )
        for name in ready:
            tiers[name] = tier
            remaining.remove(name)
        tier += 1
    return [
        DeployStep(name, tiers[name], depends[name], by_name[name].source)
        for name in sorted(by_name, key=lambda item: (tiers[item], item))
    ]


def compare(
    reference: WorkflowDocument, difference: WorkflowDocument, *, parameter_values: bool = False
) -> list[Difference]:
    """The JSON paths where two definitions differ, after unwrapping both.

    Unwrapping first means a code view export compares cleanly with an ARM GET of the
    same workflow, and a rendered template with what is deployed: drift review as a diff.
    """
    found: list[Difference] = []
    _walk(reference.definition, difference.definition, "definition", found)
    if parameter_values:
        _walk(reference.parameter_values, difference.parameter_values, "parameters", found)
    return found


def _walk(left: Any, right: Any, path: str, found: list[Difference]) -> None:
    if left is None and right is None:
        return
    if left is None or right is None:
        change = "added" if left is None else "missing"
        found.append(Difference(path, change, left, right))
        return
    if isinstance(left, Mapping) and isinstance(right, Mapping):
        for key in sorted(set(left) | set(right)):
            _walk(left.get(key), right.get(key), f"{path}.{key}", found)
        return
    if isinstance(left, list) and isinstance(right, list):
        for index in range(max(len(left), len(right))):
            _walk(
                left[index] if index < len(left) else None,
                right[index] if index < len(right) else None,
                f"{path}[{index}]",
                found,
            )
        return
    if json.dumps(left, sort_keys=True) != json.dumps(right, sort_keys=True):
        found.append(Difference(path, "changed", left, right))


def with_parameter_defaults(
    document: WorkflowDocument, *, force: bool = False
) -> tuple[dict[str, Any], int]:
    """The definition with each wrapper value copied onto its declaration as a default.

    That makes an export deployable on its own. ``$connections`` is left for the
    deployment tool to generate, and secure types are never copied: writing a secret into
    the definition is what they exist to avoid. The result then carries the SOURCE
    estate's values; ``rewrite_references`` re-points them. Returns the new definition
    and how many defaults were added.
    """
    if document.shape == "bare":
        raise InputError(
            f"{document.source} is a bare definition: it has declarations but no values to copy"
        )
    definition = copy.deepcopy(dict(document.definition))
    declarations = definition.get("parameters")
    values = document.parameter_values or {}
    added = 0
    if isinstance(declarations, dict):
        for name, declaration in declarations.items():
            if name == CONNECTIONS or not isinstance(declaration, dict):
                continue
            if declaration.get("type") in SECURE_TYPES:
                continue
            if "defaultValue" in declaration and not force:
                continue
            entry = values.get(name)
            if isinstance(entry, Mapping) and "value" in entry:
                declaration["defaultValue"] = copy.deepcopy(entry["value"])
                added += 1
    return definition, added


def rewrite_references(text: str, replacements: Sequence[tuple[str, str]]) -> str:
    """``text`` with each literal find and replace applied, in the order given.

    Estate-specific references (subscription ids, resource group and connection names,
    instance URLs) live in the serialised JSON, so rewriting the text keeps everything
    else byte-identical. Put the most specific replacement first: a later, general one
    would otherwise rewrite what an earlier one produced.
    """
    for old, new in replacements:
        if not old:
            raise InputError("a replacement needs something to find")
        text = text.replace(old, new)
    return text
