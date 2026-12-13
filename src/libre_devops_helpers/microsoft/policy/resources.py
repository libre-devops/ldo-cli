"""The resource a policy rule is evaluated against, and the value of each field it names.

A resource is its JSON as Resource Manager gives it (``az resource show``, an export, a
``GET``): ``type`` and ``name``, and ``id``, ``location``, ``kind``, ``tags``,
``properties`` and the rest when it has them. A rule names a field one of three ways:

- one of the fields Azure Policy reads itself: ``name``, ``fullName``, ``kind``, ``type``,
  ``location`` (written without spaces, in lower case, as Azure compares it), ``id``,
  ``identity.type``, ``identity.userAssignedIdentities``, ``extendedLocation.name`` and
  ``extendedLocation.type``, and the tags (``tags``, ``tags['name']``, ``tags.name``,
  ``tags[name]``)
- an alias, which reads the property its ``Catalogue`` entry gives (its path for the latest
  API version). An alias of another resource type reads nothing, as in Azure.
- an expression that gives one of those (``[concat('tags[', parameters('tagName'), ']')]``)

An alias with ``[*]`` selects every member of an array: a field condition on one is true
when it is true of every member (and so of no members), and ``field()`` gives the members'
values as an array. Inside a ``count``, the array being counted is bound to the member
being evaluated: there, the alias reads that member alone.

Public API::

    resource = Resource.from_json(data)
    found = resolve(resource, "Microsoft.Network/networkSecurityGroups/securityRules[*].access",
                    catalogue)
    found.collection, found.values
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.microsoft.policy import aliases
from libre_devops_helpers.microsoft.policy.expressions import MISSING, lookup
from libre_devops_helpers.microsoft.resource_ids import ResourceId, try_parse_resource_id

SUBSCRIPTION = "Microsoft.Resources/subscriptions"
RESOURCE_GROUP = "Microsoft.Resources/subscriptions/resourceGroups"
# What Resource Manager calls a resource group's type, which a policy rule calls RESOURCE_GROUP.
_GROUP_TYPES = {"microsoft.resources/resourcegroups", RESOURCE_GROUP.lower()}
_SEGMENT = re.compile(r"[^.\[\]]+(\[\*\])?")
_QUOTED_TAG = re.compile(r"tags\[\s*'((?:[^']|'')*)'\s*\]", re.IGNORECASE)
_BRACKET_TAG = re.compile(r"tags\[(.+)\]", re.IGNORECASE)
_DOTTED_TAG = re.compile(r"tags\.(.+)", re.IGNORECASE)

# Where each star of an alias's path was bound: the path up to it, in lower case, and the
# member chosen there.
Stars = dict[tuple[str, ...], Any]


@dataclass(frozen=True)
class Resource:
    """A resource, by its JSON, with its type as a policy rule names it."""

    data: Mapping[str, Any]
    type: str
    parsed_id: ResourceId | None = None

    @classmethod
    def from_json(cls, data: Any, *, source: str = "the resource") -> Resource:
        """The resource ``data`` describes. Raises ``InputError`` when it is not an object
        with a type."""
        if not isinstance(data, Mapping):
            raise InputError(f"{source} is not a JSON object")
        written = data.get("type")
        if not isinstance(written, str) or not written:
            raise InputError(
                f"{source} has no type",
                hint="give the resource as Resource Manager returns it: type, name, and id, "
                "location, tags and properties as it has them",
            )
        resource_type = RESOURCE_GROUP if written.lower() in _GROUP_TYPES else written
        identifier = data.get("id")
        parsed = try_parse_resource_id(identifier) if isinstance(identifier, str) else None
        return cls(data, resource_type, parsed)

    @property
    def id(self) -> str:
        """The resource's id, or empty."""
        return str(self.data.get("id") or "")

    @property
    def name(self) -> str:
        """The resource's name, or empty."""
        return str(self.data.get("name") or "")

    @property
    def full_name(self) -> str:
        """The name with its parents' (``server/database``), from its id when it has one."""
        if self.parsed_id is not None and self.parsed_id.names:
            return "/".join(self.parsed_id.names)
        return self.name

    @property
    def subscription(self) -> str:
        """The subscription id the resource is in, from its id, or empty."""
        return self.parsed_id.subscription if self.parsed_id is not None else ""

    @property
    def resource_group(self) -> str:
        """The resource group the resource is in (its own name for a group), or empty."""
        if self.parsed_id is None:
            return ""
        if self.type == RESOURCE_GROUP:
            return self.parsed_id.name
        return self.parsed_id.resource_group

    def is_type(self, name: str) -> bool:
        """Whether the resource is of type ``name``, in any case."""
        return self.type.lower() == name.lower()


@dataclass(frozen=True)
class Found:
    """A field's value: one value (``values[0]``, None when missing), or with ``collection``
    the values of every member a ``[*]`` selects."""

    values: list[Any]
    collection: bool = False
    alias: aliases.Alias | None = None
    chains: list[Stars] = field(default_factory=list)

    @property
    def value(self) -> Any:
        """The one value, or None when there is none."""
        return self.values[0] if self.values else None

    def as_function_value(self) -> Any:
        """The value ``field()`` gives: an array for a ``[*]`` alias, ``""`` for a value the
        resource does not have (Microsoft's table for missing properties), else the value."""
        if self.alias is not None and self.alias.is_array_member:
            return list(self.values)
        value = self.value
        return "" if value is None else value


def normal_location(value: Any) -> Any:
    """A location as Azure compares it: ``East US 2`` is ``eastus2``."""
    return value.replace(" ", "").lower() if isinstance(value, str) else value


def built_in(resource: Resource, name: str) -> Any:
    """The value of a field Azure Policy reads itself, ``MISSING`` for a name that is not
    one, and None for one the resource does not have."""
    lowered = name.lower()
    data = resource.data
    simple: dict[str, Callable[[], Any]] = {
        "name": lambda: data.get("name"),
        "fullname": lambda: resource.full_name or None,
        "kind": lambda: data.get("kind"),
        "type": lambda: resource.type,
        "id": lambda: data.get("id"),
        "location": lambda: normal_location(data.get("location")),
        "tags": lambda: data.get("tags"),
        "identity.type": lambda: _nested(data, "identity", "type"),
        "identity.userassignedidentities": lambda: _nested(
            data, "identity", "userAssignedIdentities"
        ),
        "extendedlocation.name": lambda: _nested(data, "extendedLocation", "name"),
        "extendedlocation.type": lambda: _nested(data, "extendedLocation", "type"),
    }
    if lowered in simple:
        return simple[lowered]()
    tag = tag_name(name)
    if tag is None:
        return MISSING
    tags = data.get("tags")
    found = lookup(tags, tag) if isinstance(tags, Mapping) else MISSING
    return None if found is MISSING else found


def tag_name(name: str) -> str | None:
    """The tag ``tags['x']``, ``tags[x]`` or ``tags.x`` names, or None for another field."""
    for pattern in (_QUOTED_TAG, _BRACKET_TAG, _DOTTED_TAG):
        found = pattern.fullmatch(name.strip())
        if found:
            text = found.group(1)
            return text.replace("''", "'") if pattern is _QUOTED_TAG else text
    return None


def _nested(data: Mapping[str, Any], *keys: str) -> Any:
    value: Any = data
    for key in keys:
        if not isinstance(value, Mapping):
            return None
        value = lookup(value, key)
        if value is MISSING:
            return None
    return value


def resolve(
    resource: Resource, name: str, catalogue: aliases.Catalogue, stars: Stars | None = None
) -> Found:
    """The value of the field ``name`` in ``resource``, with each ``[*]`` in ``stars`` bound
    to the member a ``count`` chose. Raises ``InputError`` for a name that is neither a field
    nor an alias in ``catalogue``."""
    value = built_in(resource, name)
    if value is not MISSING:
        return Found([value])
    alias = find_alias(name, catalogue)
    return read_alias(resource, alias, stars or {})


def find_alias(name: str, catalogue: aliases.Catalogue) -> aliases.Alias:
    """The alias ``name``. Raises ``InputError`` naming the command that fetches it."""
    alias = catalogue.alias(name)
    if alias is not None:
        return alias
    if aliases.resource_type_of_alias(name) is None:
        raise InputError(
            f"{name!r} is not a field a policy rule can name",
            hint="name a field (name, type, location, tags['x'] ...) or an alias "
            "(Microsoft.Storage/storageAccounts/minimumTlsVersion)",
        )
    if catalogue.resource_type(name.rsplit("/", 1)[0]) is not None:
        raise InputError(
            f"{name} is not an alias of {name.rsplit('/', 1)[0]}",
            hint="Azure refuses a definition with an alias it does not have: "
            "check the spelling against the aliases file",
        )
    raise InputError(
        f"the alias {name} is not in the aliases given",
        hint=aliases.missing_hint(name, catalogue.source),
    )


def path_segments(alias: aliases.Alias) -> list[str]:
    """The parts of an alias's path, each a name and ``[*]`` when it selects members.
    Raises ``InputError`` for a path that cannot be followed."""
    segments = alias.path.split(".")
    for segment in segments:
        if not _SEGMENT.fullmatch(segment):
            raise InputError(
                f"the alias {alias.name} reads {alias.path}, which cannot be followed offline",
                hint="paths of names, each with [*] or not, are followed",
            )
    return segments


def read_alias(resource: Resource, alias: aliases.Alias, stars: Stars) -> Found:
    """The value, or values, ``alias`` reads in ``resource``."""
    if alias.resource_type and not resource.is_type(alias.resource_type):
        # An alias of another type reads nothing: Azure reads an alias of the resource's
        # own type only.
        segments = path_segments(alias)
        unbound = _unbound(segments, stars)
        return Found([] if unbound else [None], unbound, alias, [])
    segments = path_segments(alias)
    walk = _Walk(segments, stars)
    walk.visit(resource.data, 0, (), {})
    unbound = _unbound(segments, stars)
    return Found(walk.values, unbound, alias, walk.chains)


def _unbound(segments: list[str], stars: Stars) -> bool:
    prefix: tuple[str, ...] = ()
    for segment in segments:
        prefix = (*prefix, segment.lower())
        if segment.endswith("[*]") and prefix not in stars:
            return True
    return False


class _Walk:
    """Every value a path reaches, with the member chosen at each star on the way."""

    def __init__(self, segments: list[str], stars: Stars) -> None:
        self.segments = segments
        self.stars = stars
        self.values: list[Any] = []
        self.chains: list[Stars] = []

    def visit(self, node: Any, index: int, prefix: tuple[str, ...], chain: Stars) -> None:
        if index == len(self.segments):
            self.values.append(node)
            self.chains.append(chain)
            return
        segment = self.segments[index]
        star = segment.endswith("[*]")
        here = (*prefix, segment.lower())
        child = (
            lookup(node, segment[:-3] if star else segment)
            if isinstance(node, Mapping)
            else MISSING
        )
        if not star:
            self._step(child, index, here, chain)
            return
        if here in self.stars:
            self.visit(self.stars[here], index + 1, here, {**chain, here: self.stars[here]})
            return
        if isinstance(child, list):
            for member in child:
                self.visit(member, index + 1, here, {**chain, here: member})

    def _step(self, child: Any, index: int, here: tuple[str, ...], chain: Stars) -> None:
        if child is not MISSING and child is not None:
            self.visit(child, index + 1, here, chain)
            return
        # A missing property: null, or no members at all when a star comes after it.
        if not any(segment.endswith("[*]") for segment in self.segments[index + 1 :]):
            self.values.append(None)
            self.chains.append(chain)


def star_prefix(alias: aliases.Alias) -> tuple[str, ...]:
    """The path, in lower case, of the array a ``count`` on ``alias`` counts. Raises
    ``InputError`` when the alias does not end in ``[*]``."""
    segments = path_segments(alias)
    if not alias.name.endswith("[*]") or not segments[-1].endswith("[*]"):
        raise InputError(
            f"count.field must be an alias of an array's members, ending [*], not {alias.name}"
        )
    return tuple(segment.lower() for segment in segments)


def under(prefix: tuple[str, ...], segments: list[str]) -> bool:
    """Whether the path ``segments`` starts with ``prefix``."""
    lowered = tuple(segment.lower() for segment in segments)
    return lowered[: len(prefix)] == prefix
