"""Azure Policy aliases: which property of a resource each alias reads, and what each resource
type supports.

An alias is how a rule names a property: ``Microsoft.Compute/virtualMachines/sku.name`` reads
``properties.hardwareProfile.vmSize``. The mapping is Resource Manager's, not a rule of
spelling, so it is never guessed: a ``Catalogue`` holds the aliases fetched from the
providers API (``from_provider``), saved to a file (``write``) and read back (``read``), so
evaluating needs no network. Each resource type also records whether it supports tags and a
location, which decides what a rule in ``Indexed`` mode evaluates.

The path an alias reads is its ``defaultPath``: the path for the latest API version, which
Azure uses for compliance scans of existing resources.

The file is JSON::

    {"version": 1, "resourceTypes": {"Microsoft.Network/networkSecurityGroups": {
        "capabilities": ["SupportsLocation", "SupportsTags"],
        "aliases": {"Microsoft.Network/networkSecurityGroups/securityRules[*].access": {
            "path": "properties.securityRules[*].properties.access", "modifiable": true}}}}}

Public API::

    from libre_devops_helpers.microsoft.policy import aliases

    catalogue = aliases.read(Path("tests/aliases.json"))
    alias = catalogue.alias("Microsoft.Storage/storageAccounts/minimumTlsVersion")
    print(alias.path, catalogue.resource_type("Microsoft.Storage/storageAccounts").supports_tags)
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from libre_devops_helpers.core import brand, fields
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.core.text_files import read_text

FILE_VERSION = 1
_NAMESPACE = re.compile(r"[A-Za-z][A-Za-z0-9]*(\.[A-Za-z][A-Za-z0-9]*)+")


@dataclass(frozen=True)
class Alias:
    """One alias: its name as Azure writes it, the path it reads, whether Modify may change
    it, and the resource type it is an alias of."""

    name: str
    path: str
    modifiable: bool = False
    resource_type: str = ""

    @property
    def is_array_member(self) -> bool:
        """Whether the alias selects the members of an array (its path has ``[*]``)."""
        return "[*]" in self.path


@dataclass
class ResourceType:
    """A resource type: what it supports, and its aliases by name in lower case."""

    name: str
    capabilities: tuple[str, ...] = ()
    aliases: dict[str, Alias] = field(default_factory=dict)

    @property
    def supports_tags(self) -> bool:
        """Whether resources of this type take tags."""
        return "supportstags" in {item.lower() for item in self.capabilities}

    @property
    def supports_location(self) -> bool:
        """Whether resources of this type have a location."""
        return "supportslocation" in {item.lower() for item in self.capabilities}

    @property
    def indexed(self) -> bool:
        """Whether a rule in Indexed mode evaluates this type: it takes tags and a location."""
        return self.supports_tags and self.supports_location


class Catalogue:
    """Resource types and their aliases, looked up in any case."""

    def __init__(self, types: Iterable[ResourceType] = (), *, source: str = "") -> None:
        self.source = source
        self.types: dict[str, ResourceType] = {}
        self._aliases: dict[str, Alias] = {}
        for item in types:
            self.add(item)

    def add(self, item: ResourceType) -> None:
        """Add a resource type, replacing one of the same name."""
        self.types[item.name.lower()] = item
        self._aliases.update(item.aliases)

    def resource_type(self, name: str) -> ResourceType | None:
        """The resource type ``name``, in any case, or None."""
        return self.types.get(name.lower())

    def alias(self, name: str) -> Alias | None:
        """The alias ``name``, in any case, or None."""
        return self._aliases.get(name.lower())

    def __len__(self) -> int:
        return len(self.types)

    def merged(self, other: Catalogue) -> Catalogue:
        """This catalogue with ``other``'s types added, replacing those of the same name."""
        result = Catalogue(self.types.values(), source=self.source)
        for item in other.types.values():
            result.add(item)
        return result

    def to_json(self) -> dict[str, Any]:
        """The catalogue as the file holds it, sorted so that a diff shows what changed."""
        types: dict[str, Any] = {}
        for item in sorted(self.types.values(), key=lambda entry: entry.name.lower()):
            aliases = {}
            for alias in sorted(item.aliases.values(), key=lambda entry: entry.name.lower()):
                written: dict[str, Any] = {"path": alias.path}
                if alias.modifiable:
                    written["modifiable"] = True
                aliases[alias.name] = written
            types[item.name] = {"capabilities": sorted(item.capabilities), "aliases": aliases}
        return {"version": FILE_VERSION, "resourceTypes": types}


def resource_type_of_alias(alias: str) -> str | None:
    """The namespace an alias starts with (``Microsoft.Network``), or None for a name that
    is not an alias."""
    namespace = alias.split("/", 1)[0]
    if "/" not in alias or not _NAMESPACE.fullmatch(namespace):
        return None
    return namespace


def from_provider(provider: Mapping[str, Any], wanted: Iterable[str] = ()) -> list[ResourceType]:
    """The resource types of one provider, as the providers API returns it with
    ``$expand=resourceTypes/aliases``: all of them, or those ``wanted`` names (in any case)."""
    namespace = fields.text(provider, "namespace")
    chosen = {name.lower() for name in wanted}
    found: list[ResourceType] = []
    for entry in fields.items(provider.get("resourceTypes")):
        name = f"{namespace}/{fields.text(entry, 'resourceType')}"
        if chosen and name.lower() not in chosen:
            continue
        found.append(_resource_type(name, entry))
    return found


def _resource_type(name: str, entry: Mapping[str, Any]) -> ResourceType:
    capabilities = tuple(
        part.strip() for part in fields.text(entry, "capabilities").split(",") if part.strip()
    )
    aliases: dict[str, Alias] = {}
    for raw in fields.items(entry.get("aliases")):
        alias_name = fields.text(raw, "name")
        path = fields.text(raw, "defaultPath") or _latest_path(raw)
        if not alias_name or not path:
            continue
        metadata = fields.mapping(raw.get("defaultMetadata"))
        modifiable = "modifiable" in fields.text(metadata, "attributes").lower()
        aliases[alias_name.lower()] = Alias(alias_name, path, modifiable, name)
    return ResourceType(name, capabilities, aliases)


def _latest_path(raw: Mapping[str, Any]) -> str:
    # An alias without a defaultPath reads the path of its newest API version.
    paths = fields.items(raw.get("paths"))
    if not paths:
        return ""
    newest = max(paths, key=lambda entry: max(entry.get("apiVersions") or [""]))
    return fields.text(newest, "path")


def read(path: Path) -> Catalogue:
    """The catalogue in the file ``path``, as ``write`` saved it. Raises ``InputError`` for a
    file that is not one."""
    try:
        data = json.loads(read_text(path).text)
    except ValueError as error:
        raise InputError(f"{path} is not JSON: {error}") from error
    return from_json(data, source=str(path))


def from_json(data: Any, *, source: str = "") -> Catalogue:
    """The catalogue ``data`` holds, as ``Catalogue.to_json`` gives it. Raises ``InputError``
    for anything else."""
    shown = source or "the aliases"
    if not isinstance(data, dict) or not isinstance(data.get("resourceTypes"), dict):
        target = source or "aliases.json"
        raise InputError(
            f"{shown} is not a file of aliases",
            hint=f"write one with {brand.command('azure policy aliases TYPE --save ' + target)}",
        )
    if data.get("version") != FILE_VERSION:
        raise InputError(
            f"{shown} is version {data.get('version')} of the aliases file, not {FILE_VERSION}"
        )
    return Catalogue(_read_types(data["resourceTypes"]), source=source)


def _read_types(written: Mapping[str, Any]) -> list[ResourceType]:
    types = []
    for name, entry in written.items():
        aliases = {}
        for alias_name, alias in fields.mapping(entry.get("aliases")).items():
            path = fields.text(alias, "path")
            modifiable = fields.flag(alias.get("modifiable")) is True
            aliases[alias_name.lower()] = Alias(alias_name, path, modifiable, name)
        capabilities = tuple(str(item) for item in fields.items(entry.get("capabilities")))
        types.append(ResourceType(name, capabilities, aliases))
    return types


def write(path: Path, catalogue: Catalogue) -> None:
    """Save ``catalogue`` to ``path``, as JSON a diff reads well."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(catalogue.to_json(), indent=2) + "\n", encoding="utf-8")


def missing_hint(name: str, source: str) -> str:
    """What to run to fetch the aliases of the type or alias ``name`` into ``source``."""
    namespace = resource_type_of_alias(name) or name
    target = f" --save {source}" if source else " --save aliases.json"
    return f"fetch them with {brand.command('azure policy aliases ' + namespace + target)}"
