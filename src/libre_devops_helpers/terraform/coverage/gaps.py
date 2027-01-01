"""A resource as a module writes it, held against what its provider has for it: the
arguments and nested blocks it never sets, the deprecated ones it still sets, and those the
provider does not have.

An argument or block counts as set when the resource names it, whatever value it gives, and
a dynamic block counts as the block it makes. Every block of a name is looked into by
itself, so each has to set all of that block's arguments.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from libre_devops_helpers.core import fields
from libre_devops_helpers.terraform.reader import Body

# What is found. Only MISSING can be excluded, and LEFT_OUT is counted but is no problem.
MISSING = "missing"
DEPRECATED = "deprecated"
UNKNOWN = "unknown"
NO_TIMEOUTS = "no_timeouts"
LEFT_OUT = "left_out"

# Optional and computed in every schema, and never set by a module. tags_all is the AWS
# provider's own merge of tags and default_tags.
IGNORED = frozenset({"id", "tags_all"})
# Terraform's own, which no provider's schema lists.
META_ARGUMENTS = frozenset({"for_each", "count", "depends_on", "provider"})
META_BLOCKS = frozenset({"lifecycle", "provisioner", "connection"})
TIMEOUTS = "timeouts"


@dataclass(frozen=True)
class Gap:
    """One thing found in a resource: its ``kind``, and the ``path`` of the argument or
    block, with nested blocks separated by dots."""

    kind: str
    path: str


def gaps(block: Mapping[str, Any], body: Body, prefix: str = "") -> list[Gap]:
    """What ``body`` (a resource, or a block inside one) leaves out of, or has beyond,
    ``block``, its place in the provider's schema: arguments in name order, then the blocks,
    each followed by what is found inside it."""
    attributes = fields.mapping(block.get("attributes"))
    block_types = fields.mapping(block.get("block_types"))
    settable = {name: fields.mapping(spec) for name, spec in attributes.items() if _settable(spec)}
    arguments, blocks = _used(body)
    # A list of objects may be written as blocks, though the schema has it as an argument.
    for name in [name for name in blocks if name not in block_types and name in settable]:
        arguments.add(name)
        del blocks[name]
    found = _arguments(prefix, settable, arguments)
    unknown = arguments - set(attributes) - META_ARGUMENTS
    found += [Gap(UNKNOWN, f"{prefix}{name}") for name in sorted(unknown)]
    found += _blocks(prefix, block_types, blocks)
    beyond = set(blocks) - set(block_types) - META_BLOCKS
    found += [Gap(UNKNOWN, f"{prefix}{name}") for name in sorted(beyond)]
    return found


def _settable(spec: object) -> bool:
    given = fields.mapping(spec)
    return bool(given.get("required") or given.get("optional"))


def _used(body: Body) -> tuple[set[str], dict[str, list[Body]]]:
    """The arguments ``body`` sets, and the blocks in it by name: a dynamic block under the
    name it makes, as its content."""
    blocks: dict[str, list[Body]] = {}
    for inner in body.blocks:
        if inner.type == "dynamic" and inner.labels:
            content = inner.of("content")
            blocks.setdefault(inner.labels[0], []).append(content[0] if content else Body())
        else:
            blocks.setdefault(inner.type, []).append(inner)
    return set(body.attributes), blocks


def _arguments(prefix: str, settable: Mapping[str, Mapping[str, Any]], used: set[str]) -> list[Gap]:
    found: list[Gap] = []
    for name, spec in sorted(settable.items()):
        if name in IGNORED:
            continue
        deprecated = bool(spec.get("deprecated"))
        if name not in used:
            found.append(Gap(LEFT_OUT if deprecated else MISSING, f"{prefix}{name}"))
        elif deprecated:
            found.append(Gap(DEPRECATED, f"{prefix}{name}"))
    return found


def _blocks(
    prefix: str, block_types: Mapping[str, Any], used: Mapping[str, list[Body]]
) -> list[Gap]:
    found: list[Gap] = []
    for name, spec in sorted(block_types.items()):
        inner = fields.mapping(fields.mapping(spec).get("block"))
        deprecated = bool(inner.get("deprecated"))
        if name not in used:
            found.append(Gap(_absent(name, deprecated), f"{prefix}{name}"))
            continue
        if deprecated:
            found.append(Gap(DEPRECATED, f"{prefix}{name}"))
        if name == TIMEOUTS:  # whichever of its arguments the module sets is its own choice
            continue
        for body in used[name]:
            found += gaps(inner, body, f"{prefix}{name}.")
    return found


def _absent(name: str, deprecated: bool) -> str:
    if deprecated:
        return LEFT_OUT
    return NO_TIMEOUTS if name == TIMEOUTS else MISSING
