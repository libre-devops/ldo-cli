"""The provider schema a module is held against: the resource types of every provider it
uses, as ``terraform providers schema -json`` writes them. Read from a file, or from terraform
itself, run in a folder that is initialised already: nothing here runs ``terraform init``."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from libre_devops_helpers.core import fields
from libre_devops_helpers.core.errors import CommandError, InputError
from libre_devops_helpers.core.process import CommandRunner, Outcome
from libre_devops_helpers.terraform.reader import UnreadableError, read

# Terraform's own provider, whose one resource (terraform_data) manages nothing in a cloud.
BUILT_IN = "terraform.io/builtin/terraform"
BUILT_IN_TYPES = frozenset({"terraform_data"})
# Where terraform init writes the version of each provider it chose.
LOCK_FILE = ".terraform.lock.hcl"
SCHEMA_HINT = "write one in the module's folder: terraform providers schema -json"


@dataclass(frozen=True)
class Resource:
    """One resource type: the ``provider`` it comes from, by its address, and its ``block``,
    the arguments and nested blocks the provider has for it."""

    provider: str
    block: Mapping[str, Any]


@dataclass(frozen=True)
class Schema:
    """The resource types of every provider in a schema, by name, and each provider's
    version, by its address: None when nothing says which, and a schema never does itself."""

    resources: Mapping[str, Resource] = field(default_factory=dict)
    versions: Mapping[str, str | None] = field(default_factory=dict)


def read_schema(text: str, *, versions: Mapping[str, str] | None = None) -> Schema:
    """The schema in ``text``, which is what ``terraform providers schema -json`` wrote, with
    the ``versions`` of its providers when they are known. Terraform's own provider is left
    out. An InputError when the text is not a provider schema."""
    try:
        data = json.loads(text)
    except ValueError:
        raise InputError("the provider schema is not JSON", hint=SCHEMA_HINT) from None
    if not isinstance(data, dict) or not {"format_version", "provider_schemas"} & set(data):
        raise InputError("the JSON is not a provider schema", hint=SCHEMA_HINT)
    resources: dict[str, Resource] = {}
    found: dict[str, str | None] = {}
    for address, provider in fields.mapping(data.get("provider_schemas")).items():
        if address.endswith(BUILT_IN):
            continue
        found[address] = (versions or {}).get(address)
        types = fields.mapping(fields.mapping(provider).get("resource_schemas"))
        for name, resource in types.items():
            block = fields.mapping(fields.mapping(resource).get("block"))
            resources[name] = Resource(address, block)
    return Schema(resources, found)


def load_schema(path: Path) -> Schema:
    """The schema in the file at ``path``. An InputError when it cannot be read, or is not a
    provider schema. A file does not say which versions it was written from."""
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise InputError(f"cannot read {path}: {exc.strerror or exc}", hint=SCHEMA_HINT) from None
    except UnicodeDecodeError:
        raise InputError(f"{path} is not UTF-8 text", hint=SCHEMA_HINT) from None
    try:
        return read_schema(text)
    except InputError as exc:
        raise InputError(f"{path}: {exc}", hint=exc.hint) from None


def dump_schema(tool: CommandRunner, folder: Path) -> Schema:
    """The schema of the providers ``folder`` is initialised with, from ``tool`` (terraform,
    or tofu) run there, with the versions its lock file names. A CommandError saying to
    initialise the folder when the tool cannot give one: it is never initialised from here."""
    outcome = tool.attempt(f"-chdir={folder}", "providers", "schema", "-json")
    if outcome.code != 0:
        raise CommandError(
            f"{tool.name} has no provider schema for {folder}: {_said(outcome)}",
            hint=f"initialise it first ({tool.name} init -backend=false), or give the schema "
            "as a file",
        )
    try:
        return read_schema(outcome.out, versions=locked_versions(folder))
    except InputError as exc:
        raise CommandError(f"{tool.name} gave no provider schema for {folder}: {exc}") from None


def _said(outcome: Outcome) -> str:
    """The error a tool gave, without the box it draws around it: its exit code when it
    named none."""
    for line in outcome.err.splitlines():
        _before, found, said = line.partition("Error: ")
        if found and said.strip():
            return said.strip()
    return f"it ended with exit code {outcome.code}"


def locked_versions(folder: Path) -> dict[str, str]:
    """The version of each provider in ``folder``'s lock file, by the provider's address:
    empty when it has none, or one that cannot be read."""
    try:
        body = read((folder / LOCK_FILE).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, UnreadableError):
        return {}
    versions: dict[str, str] = {}
    for block in body.of("provider"):
        version = block.attributes.get("version")
        if block.labels and version is not None:
            versions[block.labels[0]] = version.text.strip('"')
    return versions
