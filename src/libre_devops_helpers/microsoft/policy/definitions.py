"""Azure Policy definitions read from files, and the parameter values they are evaluated with.

A file holds a definition in any of the shapes it is found in, as JSON or YAML:

- the whole definition, as the portal exports it, ``az policy definition show`` gives it, or
  a policy library keeps it: ``{"name": ..., "properties": {"policyRule": ...}}``
- its properties alone: ``{"mode": ..., "parameters": ..., "policyRule": ...}``
- the rule alone: ``{"if": ..., "then": ...}``

A definition without a mode is read as ``Indexed``, as Azure reads it (Microsoft: "A null
mode is the same as using indexed"). Only the Resource Manager modes, ``All`` and
``Indexed``, are evaluated: a resource provider mode (``Microsoft.Kubernetes.Data``) is
evaluated by its provider, not by Resource Manager, and is refused by name.

Public API::

    from libre_devops_helpers.microsoft.policy import definitions

    definition = definitions.load(Path("deny-public-ip.json"))
    values = definitions.resolve_parameters(definition, {"effect": "Deny"})
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from libre_devops_helpers.core import json_text, yaml_reader
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.core.text_files import read_text

MODES = {"all": "All", "indexed": "Indexed"}
_PARAMETER_TYPES: dict[str, Callable[[Any], bool]] = {
    "string": lambda value: isinstance(value, str),
    "array": lambda value: isinstance(value, list),
    "object": lambda value: isinstance(value, Mapping),
    "boolean": lambda value: isinstance(value, bool),
    "integer": lambda value: isinstance(value, int) and not isinstance(value, bool),
    "float": lambda value: isinstance(value, int | float) and not isinstance(value, bool),
    "datetime": lambda value: isinstance(value, str),
}

Locator = Callable[[tuple[str | int, ...]], str]


@dataclass
class Definition:
    """A policy definition: its name, mode, parameters and rule, and where it came from.

    ``where(path)`` names the place of a part of the rule (keys and item numbers under
    ``policyRule``) as ``file:line:column``, for what is said of it."""

    name: str
    rule: dict[str, Any]
    mode: str = "Indexed"
    mode_given: bool = True
    display_name: str = ""
    id: str = ""
    parameters: dict[str, dict[str, Any]] = field(default_factory=dict)
    source: str = ""
    locate: Locator | None = None

    def where(self, path: tuple[str | int, ...] = ()) -> str:
        """``file:line:column`` of the part of the rule at ``path``, or the file alone."""
        if self.locate is None:
            return self.source
        return self.locate(path)


def load(path: Path) -> Definition:
    """The definition in the file ``path``. Raises ``InputError`` for a file that holds none."""
    document, places = read_document(read_text(path).text, str(path))
    return from_document(document, source=str(path), name=path.stem, places=places)


def from_document(
    document: Any,
    *,
    source: str = "",
    name: str = "",
    places: Callable[[tuple[str | int, ...]], tuple[int, int]] | None = None,
) -> Definition:
    """The definition ``document`` holds, in any of its shapes. ``places`` gives the line and
    column of a path in the document, for messages."""
    if not isinstance(document, Mapping):
        raise InputError(f"{source or 'the definition'} is not a JSON object")
    properties, prefix = _properties(document, source)
    rule = properties if prefix[-1:] == ("if",) else properties.get("policyRule")
    rule_prefix: tuple[str | int, ...] = (
        prefix[:-1] if prefix[-1:] == ("if",) else (*prefix, "policyRule")
    )
    if not isinstance(rule, Mapping) or "if" not in rule or "then" not in rule:
        raise InputError(
            f"{source or 'the definition'}: the policy rule needs an if and a then",
            hint='a rule is {"if": {...condition...}, "then": {"effect": ...}}',
        )
    raw_mode = properties.get("mode") if prefix[-1:] != ("if",) else None
    definition = Definition(
        name=str(document.get("name") or name),
        rule=dict(rule),
        mode=_mode(raw_mode, source),
        mode_given=raw_mode is not None,
        display_name=str(properties.get("displayName") or ""),
        id=str(document.get("id") or ""),
        parameters=_parameter_specs(properties.get("parameters"), source),
        source=source,
    )
    if places is not None:
        definition.locate = _locator(source, places, rule_prefix)
    return definition


def read_document(
    text: str, source: str
) -> tuple[Any, Callable[[tuple[str | int, ...]], tuple[int, int]] | None]:
    """The first document in ``text``, JSON or YAML (by the name ``source`` ends with, else
    JSON when it reads as JSON), and where each of its parts is written."""
    if not source.lower().endswith((".yaml", ".yml")):
        try:
            parsed = json_text.parse(text)
        except InputError as error:
            if text.lstrip().startswith(("{", "[")) or source.lower().endswith(".json"):
                raise InputError(f"{source}: {error}") from error
        else:
            places = json_text.Places(text)
            return parsed.documents[0], lambda at: places.at(at)
    scanned = yaml_reader.scan(text)
    if scanned.error is not None or scanned.places is None:
        raise InputError(f"{source}: {scanned.error}")
    yaml_places = scanned.places
    return scanned.documents[0], lambda at: yaml_places.at(0, at)


def _properties(
    document: Mapping[str, Any], source: str
) -> tuple[Mapping[str, Any], tuple[str, ...]]:
    nested = document.get("properties")
    if isinstance(nested, Mapping) and "policyRule" in nested:
        return nested, ("properties",)
    if "policyRule" in document:
        return document, ()
    if "if" in document and "then" in document:
        return document, ("if",)
    raise InputError(
        f"{source or 'the file'} holds no policy rule",
        hint="give a definition (its properties.policyRule), its properties (policyRule), "
        "or a rule (if and then)",
    )


def _mode(raw: Any, source: str) -> str:
    if raw is None:
        return "Indexed"
    mode = MODES.get(str(raw).lower())
    if mode is None:
        raise InputError(
            f"{source or 'the definition'}: mode {raw!r} is evaluated by its resource provider, "
            "not by Resource Manager",
            hint="rules in the All and Indexed modes are the ones evaluated offline",
        )
    return mode


def _parameter_specs(raw: Any, source: str) -> dict[str, dict[str, Any]]:
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise InputError(f"{source or 'the definition'}: parameters is not an object")
    specs: dict[str, dict[str, Any]] = {}
    for name, spec in raw.items():
        if not isinstance(spec, Mapping):
            raise InputError(f"{source or 'the definition'}: parameter {name} is not an object")
        specs[str(name)] = dict(spec)
    return specs


def _locator(
    source: str,
    places: Callable[[tuple[str | int, ...]], tuple[int, int]],
    prefix: tuple[str | int, ...],
) -> Locator:
    def where(path: tuple[str | int, ...]) -> str:
        try:
            line, column = places((*prefix, *path))
        except (KeyError, IndexError, TypeError):
            return source
        return f"{source}:{line}:{column}"

    return where


def parameter_value(text: str, spec: Mapping[str, Any] | None) -> Any:
    """A parameter value given on the command line: JSON when it reads as JSON (an array,
    an object, a number, true or false), else text; always text for a String parameter."""
    wanted = str((spec or {}).get("type", "")).lower()
    if wanted == "string":
        return text
    try:
        return json.loads(text)
    except ValueError:
        return text


def given_parameters(document: Any, source: str) -> dict[str, Any]:
    """Parameter values from a file: ``{name: value}``, Azure's ``{name: {"value": value}}``,
    or either under a ``parameters`` key, as a parameter file or an assignment has them."""
    if isinstance(document, Mapping) and isinstance(document.get("parameters"), Mapping):
        document = document["parameters"]
    if not isinstance(document, Mapping):
        raise InputError(f"{source}: parameter values are an object of names and values")
    values: dict[str, Any] = {}
    for name, value in document.items():
        wrapped = isinstance(value, Mapping) and set(value) == {"value"}
        values[str(name)] = value["value"] if wrapped else value
    return values


def resolve_parameters(definition: Definition, given: Mapping[str, Any]) -> dict[str, Any]:
    """Every parameter's value: given, else its default. Raises ``InputError`` for a value
    given for no parameter, a parameter with neither, or a value its type or allowed values
    refuse (compared exactly, as Azure does when it assigns the definition)."""
    specs = {name.casefold(): (name, spec) for name, spec in definition.parameters.items()}
    unknown = sorted(name for name in given if name.casefold() not in specs)
    if unknown:
        known = ", ".join(definition.parameters) or "none"
        raise InputError(
            f"{definition.name} has no parameter {', '.join(unknown)}",
            hint=f"its parameters: {known}",
        )
    chosen = {name.casefold(): value for name, value in given.items()}
    values: dict[str, Any] = {}
    missing: list[str] = []
    for folded, (name, spec) in specs.items():
        if folded in chosen:
            values[name] = chosen[folded]
        elif "defaultValue" in spec:
            values[name] = spec["defaultValue"]
        else:
            missing.append(name)
            continue
        _check_value(definition.name, name, spec, values[name])
    if missing:
        raise InputError(
            f"{definition.name} needs a value for {', '.join(missing)}, which has no default",
            hint="give each with --param NAME=VALUE, or in a file with --params",
        )
    return values


def _check_value(definition: str, name: str, spec: Mapping[str, Any], value: Any) -> None:
    wanted = str(spec.get("type", "")).lower()
    check = _PARAMETER_TYPES.get(wanted)
    if check is not None and not check(value):
        raise InputError(f"{definition}: parameter {name} is a {spec.get('type')}, not {value!r}")
    allowed = spec.get("allowedValues")
    if not isinstance(allowed, list):
        return
    refused = _refused(value, allowed)
    if refused:
        found = ", ".join(json.dumps(item) for item in refused)
        shown = ", ".join(json.dumps(item) for item in allowed)
        verdict = "is not an allowed value" if len(refused) == 1 else "are not allowed values"
        raise InputError(
            f"{definition}: {found} {verdict} of {name}",
            hint=f"its allowed values, compared exactly: {shown}",
        )


def _refused(value: Any, allowed: list[Any]) -> list[Any]:
    """What of ``value`` is not allowed. An Array parameter's allowed values are those of its
    items, so a list may hold any of them, and what is refused is each item that is not one. An
    empty list of allowed values limits nothing: definitions of Microsoft's own have one."""
    if not allowed or value in allowed:
        return []
    if isinstance(value, list):
        return [item for item in value if item not in allowed]
    return [value]
