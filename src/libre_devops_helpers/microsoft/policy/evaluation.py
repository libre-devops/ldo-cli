"""What an Azure Policy definition decides about a resource, offline.

``evaluate`` takes a definition, the parameters' values and a resource, and says what Azure
would do, in Azure's order:

1. **The effect.** ``then.effect``, read from its parameter. ``Disabled`` stops there.
2. **The mode.** Azure never evaluates the ``Microsoft.Resources`` types other than
   subscriptions and resource groups. ``Indexed`` evaluates only the types that take tags and
   a location (the aliases file records which), and neither subscriptions nor resource
   groups.
3. **Applicability.** For ``AuditIfNotExists`` and ``DeployIfNotExists`` the whole ``if``
   decides: false, and the rule does not apply. For every other effect only the ``type``,
   ``name`` and ``kind`` conditions decide, as Microsoft's applicability rules give: the
   ``type`` conditions always, and ``name`` and ``kind`` only beside other conditions. A rule
   with a ``location`` condition does not apply to subscriptions.
4. **Compliance.** The ``if`` evaluated in full. False is compliant. True is the effect:
   ``Append`` and ``Modify`` give the resource as the change leaves it (an ``Append`` that
   would change a value already set is a deny); the ``IfNotExists`` effects look for a related
   resource of ``details.type`` that meets the ``existenceCondition``, and finding one is
   compliant.

A function Azure cannot evaluate (``TemplateFailure``) fails the evaluation, which Azure
answers with a deny: the outcome is ``failed``.

Public API::

    from libre_devops_helpers.microsoft.policy import evaluation

    result = evaluation.evaluate(definition, resource, parameters=values, catalogue=catalogue,
                                 now=datetime.now(UTC))
    print(result.outcome, result.reason)
"""

from __future__ import annotations

import copy
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.microsoft.policy import expressions, resources
from libre_devops_helpers.microsoft.policy.aliases import Catalogue, missing_hint
from libre_devops_helpers.microsoft.policy.conditions import (
    Conditions,
    Context,
    Step,
    same,
)
from libre_devops_helpers.microsoft.policy.definitions import Definition
from libre_devops_helpers.microsoft.policy.expressions import TemplateFailure, kind, lookup
from libre_devops_helpers.microsoft.policy.resources import (
    RESOURCE_GROUP,
    SUBSCRIPTION,
    Resource,
)

COMPLIANT = "compliant"
NOT_APPLICABLE = "not_applicable"
FAILED = "failed"
EFFECTS = {
    name.lower(): name
    for name in (
        "Append",
        "Audit",
        "AuditAction",
        "AuditIfNotExists",
        "Deny",
        "DenyAction",
        "DeployIfNotExists",
        "Disabled",
        "Manual",
        "Modify",
    )
}
IF_NOT_EXISTS = frozenset({"AuditIfNotExists", "DeployIfNotExists"})
# The outcomes that are not Azure acting on the resource.
QUIET = frozenset({COMPLIANT, NOT_APPLICABLE, "Disabled"})
_DECIDING = ("type", "name", "kind")


@dataclass
class Result:
    """What a definition decides about one resource.

    ``outcome`` is ``compliant``, ``not_applicable``, ``failed`` or the effect Azure applies
    (``Deny``, ``Audit``, ``Modify`` ...); ``reason`` says why. ``resource_after`` is the
    resource as ``Append`` or ``Modify`` leaves it, and ``related`` the related resource that
    made an ``IfNotExists`` effect compliant."""

    definition: str
    resource: str
    resource_type: str
    effect: str
    outcome: str
    reason: str
    resource_after: dict[str, Any] | None = None
    related: str = ""
    trace: list[Step] = field(default_factory=list)

    @property
    def acts(self) -> bool:
        """Whether Azure would act on the resource: deny, audit, change or flag it, or fail
        to evaluate (which denies a request)."""
        return self.outcome not in QUIET

    def to_json(self) -> dict[str, Any]:
        """The result as ``-o json`` gives it."""
        data: dict[str, Any] = {
            "definition": self.definition,
            "resource": self.resource,
            "resource_type": self.resource_type,
            "effect": self.effect,
            "outcome": self.outcome,
            "acts": self.acts,
            "reason": self.reason,
        }
        if self.resource_after is not None:
            data["resource_after"] = self.resource_after
        if self.related:
            data["related"] = self.related
        if self.trace:
            data["trace"] = [step_json(step) for step in self.trace]
        return data


def step_json(step: Step) -> dict[str, Any]:
    """One trace step as ``-o json`` gives it."""
    return {
        "path": step.shown_path,
        "condition": step.condition,
        "value": step.value,
        "result": step.result,
        "where": step.where,
    }


@dataclass(frozen=True)
class Settings:
    """What an evaluation reads besides the definition and the resource."""

    parameters: Mapping[str, Any]
    catalogue: Catalogue
    now: datetime
    related: Sequence[Resource] = ()
    request: Mapping[str, Any] = field(default_factory=dict)
    explain: bool = False


def evaluate(definition: Definition, resource: Resource, settings: Settings) -> Result:
    """What ``definition`` decides about ``resource``. Raises ``InputError`` for a definition
    or resource that cannot be evaluated (an alias not in the catalogue, an operator Azure
    does not have); a function that fails is the ``failed`` outcome."""
    run = _Run(definition, resource, settings)
    try:
        return run.result()
    except TemplateFailure as failure:
        return run.finish(
            FAILED,
            f"{failure} Azure fails the evaluation, and a failed evaluation denies a request.",
        )


class _Run:
    """One evaluation: the definition, the resource and the settings, and what is found."""

    def __init__(self, definition: Definition, resource: Resource, settings: Settings) -> None:
        self.definition = definition
        self.resource = resource
        self.settings = settings
        self.trace: list[Step] = []
        self.effect = ""
        self.context = Context(
            resource,
            settings.catalogue,
            settings.parameters,
            settings.now,
            request=settings.request,
            policy={
                "assignmentId": "",
                "definitionId": definition.id,
                "setDefinitionId": "",
                "definitionReferenceId": "",
            },
        )

    def result(self) -> Result:
        self.effect = self._effect()
        if self.effect == "Disabled":
            return self.finish(
                "Disabled", "the effect is Disabled, so Azure does not evaluate the rule"
            )
        skipped = self._mode_skips()
        if skipped:
            return self.finish(NOT_APPLICABLE, skipped)
        if self.effect in IF_NOT_EXISTS:
            return self._if_not_exists()
        refused = self._applicability()
        if refused:
            return self.finish(NOT_APPLICABLE, refused)
        if not self._matches():
            return self.finish(COMPLIANT, "the if is false, so the resource is compliant")
        return self._act()

    def finish(self, outcome: str, reason: str, **extra: Any) -> Result:
        return Result(
            definition=self.definition.name,
            resource=self.resource.id or self.resource.name,
            resource_type=self.resource.type,
            effect=self.effect,
            outcome=outcome,
            reason=reason,
            trace=self.trace if self.settings.explain else [],
            **extra,
        )

    def conditions(
        self, *, counted: frozenset[str] | None = None, trace: bool = True
    ) -> Conditions:
        return Conditions(
            self.context,
            trace=self.trace if trace and counted is None else None,
            counted=counted,
            locate=self.definition.where,
        )

    def _rule_part(self, name: str) -> tuple[Any, str]:
        key = _key(self.definition.rule, name)
        if key is None:
            raise InputError(f"{self.definition.where()}: the policy rule has no {name}")
        return self.definition.rule[key], key

    def _then(self) -> Mapping[str, Any]:
        then, key = self._rule_part("then")
        if not isinstance(then, Mapping):
            raise InputError(f"{self.definition.where((key,))}: then is an object")
        return then

    def _effect(self) -> str:
        then = self._then()
        key = _key(then, "effect")
        if key is None:
            raise InputError(f"{self.definition.where(('then',))}: then has no effect")
        written = expressions.evaluate_text(then[key], self.conditions().scope)
        effect = EFFECTS.get(str(written).lower())
        if effect is None:
            raise InputError(
                f"{self.definition.where(('then', key))}: {written!r} is not an effect "
                "that can be evaluated",
                hint="the effects: " + ", ".join(EFFECTS.values()),
            )
        return effect

    def _mode_skips(self) -> str:
        if self.resource.type.lower().startswith("microsoft.resources/") and not (
            self.resource.is_type(SUBSCRIPTION) or self.resource.is_type(RESOURCE_GROUP)
        ):
            return (
                f"Azure Policy evaluates no {self.resource.type}: of the Microsoft.Resources "
                "types it evaluates only subscriptions and resource groups"
            )
        if self.definition.mode != "Indexed":
            return ""
        if self.resource.is_type(SUBSCRIPTION) or self.resource.is_type(RESOURCE_GROUP):
            return "a rule in Indexed mode evaluates no subscriptions or resource groups"
        found = self.settings.catalogue.resource_type(self.resource.type)
        if found is None:
            raise InputError(
                f"Indexed mode evaluates only types with tags and a location, and the aliases "
                f"given do not say whether {self.resource.type} has them",
                hint=missing_hint(
                    self.resource.type.split("/", 1)[0], self.settings.catalogue.source
                ),
            )
        if not found.indexed:
            return (
                "a rule in Indexed mode evaluates only types with tags and a location, "
                f"and {self.resource.type} has not both"
            )
        return ""

    def _matches(self) -> bool:
        condition, key = self._rule_part("if")
        return self.conditions().test(condition, (key,))

    def _applicability(self) -> str:
        condition, key = self._rule_part("if")
        names, other = _field_names(condition)
        if "location" in names and self.resource.is_type(SUBSCRIPTION):
            return "the rule has a location condition, so does not apply to subscriptions"
        counted = _counted(names, other)
        if not self.conditions(counted=counted).test(condition, (key,)):
            deciding = ", ".join(sorted(counted)) or "type"
            return f"the rule's {deciding} conditions do not match the resource"
        return ""

    def _act(self) -> Result:
        if self.effect == "Append":
            return self._append()
        if self.effect == "Modify":
            return self._modify()
        return self.finish(self.effect, f"the if is true, so Azure applies {self.effect}")

    # Append and Modify --------------------------------------------------------------

    def _details(self) -> Any:
        then = self._then()
        key = _key(then, "details")
        if key is None:
            raise InputError(f"{self.definition.where(('then',))}: {self.effect} needs details")
        return then[key]

    def _append(self) -> Result:
        details = self._details()
        entries = details if isinstance(details, list) else [details]
        after = copy.deepcopy(dict(self.resource.data))
        scope = self.conditions().scope
        for entry in entries:
            if not isinstance(entry, Mapping):
                raise InputError(
                    f"{self.definition.where(('then', 'details'))}: each entry is an object"
                )
            name = expressions.evaluate_text(entry.get("field"), scope)
            value = evaluate_deep(entry.get("value"), scope)
            conflict = _append_one(after, self._target(name), value)
            if conflict:
                return self.finish(
                    "Deny", f"{conflict}, and an Append that would change a value Azure denies"
                )
        return self.finish(
            "Append", "the if is true, so Azure appends to the request", resource_after=after
        )

    def _modify(self) -> Result:
        details = self._details()
        operations = details.get("operations") if isinstance(details, Mapping) else None
        if not isinstance(operations, list) or not operations:
            raise InputError(
                f"{self.definition.where(('then', 'details'))}: Modify needs operations"
            )
        after = copy.deepcopy(dict(self.resource.data))
        scope = self.conditions().scope
        for number, operation in enumerate(operations):
            if not isinstance(operation, Mapping):
                raise InputError(
                    f"{self.definition.where(('then', 'details', 'operations', number))}: "
                    "an operation is an object"
                )
            if not self._operation_applies(operation, scope, number):
                continue
            name = expressions.evaluate_text(operation.get("field"), scope)
            target = self._target(name, modifying=True)
            verb = str(operation.get("operation", "")).lower()
            _modify_one(after, target, verb, evaluate_deep(operation.get("value"), scope))
        return self.finish(
            "Modify", "the if is true, so Azure modifies the resource", resource_after=after
        )

    def _operation_applies(self, operation: Mapping[str, Any], scope: Any, number: int) -> bool:
        condition = operation.get("condition")
        if condition is None:
            return True
        if expressions.is_expression(condition):
            called = {
                call.name.lower()
                for call in expressions.calls_in(expressions.parse(condition[1:-1]))
            }
            refused = called & {"field", "resourcegroup", "subscription"}
            if refused:
                raise InputError(
                    f"{self.definition.where(('then', 'details', 'operations', number))}: "
                    f"an operation's condition cannot call {', '.join(sorted(refused))}()",
                    hint="Azure refuses the definition",
                )
        decided = expressions.evaluate_text(condition, scope)
        if not isinstance(decided, bool):
            raise TemplateFailure(
                f"an operation's condition gives {kind(decided)}, not true or false"
            )
        return decided

    def _target(self, name: Any, *, modifying: bool = False) -> _Target:
        if not isinstance(name, str):
            raise InputError(
                f"{self.definition.where(('then', 'details'))}: field names a field, "
                f"not {kind(name)}"
            )
        if name.lower() == "tags":
            return _Target(name, ["tags"])
        tag = resources.tag_name(name)
        if tag is not None:
            return _Target(name, ["tags", tag], tag=True)
        alias = resources.find_alias(name, self.settings.catalogue)
        if modifying and not alias.modifiable:
            raise InputError(
                f"{alias.name} is not modifiable, so Modify cannot change it",
                hint="Azure refuses the definition; the aliases file marks the aliases "
                "Modify may change",
            )
        return _Target(alias.name, resources.path_segments(alias))

    # The IfNotExists effects ---------------------------------------------------------

    def _if_not_exists(self) -> Result:
        if not self._matches():
            return self.finish(NOT_APPLICABLE, f"the if is false, so {self.effect} does not apply")
        details = self._details()
        if not isinstance(details, Mapping):
            raise InputError(f"{self.definition.where(('then', 'details'))}: details is an object")
        wanted = _Wanted.read(details, self.conditions().scope, self.resource)
        candidates = [item for item in self.settings.related if wanted.holds(item)]
        if not candidates:
            return self.finish(
                self.effect, f"no related {wanted.type} was given where the rule looks"
            )
        condition_key = _key(details, "existenceCondition")
        for candidate in candidates:
            if condition_key is None or self._exists(
                candidate, details[condition_key], condition_key
            ):
                return self.finish(
                    COMPLIANT,
                    f"the related {wanted.type} {candidate.name} meets the existence condition",
                    related=candidate.id or candidate.name,
                )
        return self.finish(self.effect, f"no related {wanted.type} meets the existence condition")

    def _exists(self, candidate: Resource, condition: Any, key: str) -> bool:
        context = Context(
            candidate,
            self.settings.catalogue,
            self.settings.parameters,
            self.settings.now,
            request=self.settings.request,
            policy=self.context.policy,
            function_resource=self.resource,
        )
        checker = Conditions(context, trace=self.trace, locate=self.definition.where)
        return checker.test(condition, ("then", "details", key))


def _key(node: Mapping[str, Any], name: str) -> str | None:
    if name in node:
        return name
    folded = name.casefold()
    return next((key for key in node if key.casefold() == folded), None)


def _field_names(condition: Any) -> tuple[set[str], bool]:
    """The field names (lower case) the rule's field conditions name as written, and whether
    it has any other condition: a value or count condition, or a field given by an expression."""
    names: set[str] = set()
    other = False
    stack = [condition]
    while stack:
        node = stack.pop()
        if isinstance(node, list):
            stack.extend(node)
            continue
        if not isinstance(node, Mapping):
            continue
        logical = [key for key in node if key.casefold() in ("allof", "anyof", "not")]
        if logical:
            stack.extend(node[key] for key in logical)
            continue
        written = node.get(_key(node, "field") or "field")
        if isinstance(written, str) and not expressions.is_expression(written):
            names.add(written.lower())
        else:
            other = True
    return names, other


def _counted(names: set[str], other: bool) -> frozenset[str]:
    """The fields whose conditions decide applicability (Microsoft's applicability rules):
    the type always; name and kind only beside other conditions; nothing at all when there
    is no type condition and nothing else."""
    deciding = {name for name in names if name in _DECIDING}
    other = other or bool(names - set(_DECIDING))
    if not other:
        return frozenset({"type"} & deciding)
    return frozenset(deciding)


def evaluate_deep(value: Any, scope: Any) -> Any:
    """``value`` with every expression in it evaluated, however deep."""
    if isinstance(value, Mapping):
        return {key: evaluate_deep(item, scope) for key, item in value.items()}
    if isinstance(value, list):
        return [evaluate_deep(item, scope) for item in value]
    return expressions.evaluate_text(value, scope)


@dataclass(frozen=True)
class _Target:
    """Where Append or Modify writes: the field as named, and its path's parts."""

    name: str
    segments: list[str]
    tag: bool = False


def _container(
    data: dict[str, Any], segments: Sequence[str], *, create: bool
) -> dict[str, Any] | None:
    """The object holding the last part of a path, made on the way when ``create``."""
    node: Any = data
    for segment in segments[:-1]:
        child = lookup(node, segment)
        if child is expressions.MISSING or child is None:
            if not create:
                return None
            child = {}
            node[segment] = child
        if not isinstance(child, dict):
            return None
        node = child
    return node if isinstance(node, dict) else None


def _set(node: dict[str, Any], key: str, value: Any) -> None:
    # Keep the key as the resource writes it, in whatever case.
    existing = next((name for name in node if name.casefold() == key.casefold()), key)
    node[existing] = value


def _append_one(after: dict[str, Any], target: _Target, value: Any) -> str:
    """Append ``value`` at ``target``; what it would change instead, when it would."""
    stars = [number for number, segment in enumerate(target.segments) if segment.endswith("[*]")]
    if stars and stars != [len(target.segments) - 1]:
        raise InputError(f"Append is evaluated for an array ([*] last), not for {target.name}")
    if stars:
        segments = [*target.segments[:-1], target.segments[-1][:-3]]
        node = _container(after, segments, create=True)
        if node is None:
            raise InputError(f"{target.name} does not lead to an array in the resource")
        found = lookup(node, segments[-1])
        members = list(found) if isinstance(found, list) else []
        members.extend(value if isinstance(value, list) else [value])
        _set(node, segments[-1], members)
        return ""
    node = _container(after, target.segments, create=True)
    if node is None:
        raise InputError(f"{target.name} does not lead to a property in the resource")
    existing = lookup(node, target.segments[-1])
    if existing is expressions.MISSING or existing is None:
        _set(node, target.segments[-1], value)
        return ""
    if same(existing, value):
        return ""
    return f"{target.name} is {existing!r} and the rule appends {value!r}"


def _modify_one(after: dict[str, Any], target: _Target, verb: str, value: Any) -> None:
    """Apply one Modify operation to ``after``."""
    if verb not in ("addorreplace", "add", "remove"):
        raise InputError(
            f"{verb!r} is not a Modify operation", hint="the operations: addOrReplace, add, remove"
        )
    if verb == "remove" and not target.tag:
        raise InputError(f"Modify removes tags only, not {target.name}")
    for node, key in _places(after, target):
        exists = lookup(node, key) not in (expressions.MISSING, None)
        if verb == "remove":
            existing = next((name for name in node if name.casefold() == key.casefold()), None)
            if existing is not None:
                del node[existing]
        elif verb == "addorreplace" or not exists:
            _set(node, key, value)


def _places(after: dict[str, Any], target: _Target) -> Iterable[tuple[dict[str, Any], str]]:
    """Each object and key a Modify target names: one, or one per member of a ``[*]``."""
    if target.segments[-1].endswith("[*]"):
        raise InputError(f"Modify sets a property, not an array's members: {target.name}")
    nodes: list[Any] = [after]
    for segment in target.segments[:-1]:
        nodes = list(_step_into(nodes, segment))
    return [(node, target.segments[-1]) for node in nodes if isinstance(node, dict)]


def _step_into(nodes: list[Any], segment: str) -> Iterable[Any]:
    star = segment.endswith("[*]")
    name = segment[:-3] if star else segment
    for node in nodes:
        child = lookup(node, name)
        if star:
            yield from (child if isinstance(child, list) else [])
        elif isinstance(child, dict):
            yield child
        elif child is expressions.MISSING or child is None:
            created: dict[str, Any] = {}
            _set(node, name, created)
            yield created


@dataclass(frozen=True)
class _Wanted:
    """The related resource an IfNotExists effect looks for, and where."""

    type: str
    name: str
    group: str
    scope: str
    resource: Resource

    @classmethod
    def read(cls, details: Mapping[str, Any], scope: Any, resource: Resource) -> _Wanted:
        def part(name: str) -> str:
            key = _key(details, name)
            value = expressions.evaluate_text(details[key], scope) if key is not None else ""
            return str(value or "")

        wanted_type = part("type")
        if not wanted_type:
            raise InputError(
                "an IfNotExists effect needs details.type, the related resource's type"
            )
        return cls(
            wanted_type,
            part("name"),
            part("resourceGroupName"),
            part("existenceScope") or "ResourceGroup",
            resource,
        )

    def holds(self, candidate: Resource) -> bool:
        """Whether ``candidate`` is a resource the effect looks for, where it looks."""
        if not candidate.is_type(self.type):
            return False
        if self.name and self.name.lower() not in (
            candidate.name.lower(),
            candidate.full_name.lower(),
        ):
            return False
        return self._placed(candidate)

    def _placed(self, candidate: Resource) -> bool:
        # A related resource or a resource without an id is taken to be where the rule
        # looks, so a test case can leave ids out.
        if candidate.parsed_id is None or self.resource.parsed_id is None:
            return True
        under = self.type.lower().startswith(self.resource.type.lower() + "/")
        parent = candidate.parsed_id.parent
        if under or parent is not None:
            own = self.resource.id.lower()
            return candidate.id.lower().startswith(own + "/") or (
                parent is not None and parent.id.lower() == own
            )
        if candidate.subscription.lower() != self.resource.subscription.lower():
            return False
        if self.scope.lower() == "subscription":
            return True
        group = self.group or self.resource.resource_group
        return candidate.resource_group.lower() == group.lower()
