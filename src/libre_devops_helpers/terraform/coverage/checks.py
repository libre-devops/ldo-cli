"""A module checked against the schema of its providers: every resource in the ``.tf`` files
of its own folder, what each leaves out or should not set, the gaps it lists on purpose, and
the entries of that list which are no gap any more."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from libre_devops_helpers.core import fields
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.terraform.coverage.exclusions import FILE, read_exclusions
from libre_devops_helpers.terraform.coverage.gaps import (
    DEPRECATED,
    LEFT_OUT,
    MISSING,
    NO_TIMEOUTS,
    UNKNOWN,
    gaps,
)
from libre_devops_helpers.terraform.coverage.schema import BUILT_IN_TYPES, Schema
from libre_devops_helpers.terraform.reader import Block, UnreadableError, read

# An entry of the exclusions file that excludes nothing.
STALE = "stale_exclusion"

_WHAT_TO_DO = {
    MISSING: "the provider has it and the module never sets it: expose it, or list it in "
    f"{FILE} with the reason",
    DEPRECATED: "the provider has deprecated it: stop setting it",
    UNKNOWN: "the provider's schema has no such argument or block: remove it",
    NO_TIMEOUTS: "the resource takes a timeouts block and has none: add one",
}
_NOT_A_GAP = "it is excluded but is not a gap any more: remove the entry"


@dataclass(frozen=True)
class Problem:
    """One thing to put right: the ``file`` and ``line`` of the resource (the exclusions
    file, and no line, for an entry of it), the ``resource`` as its type and name, the
    ``kind`` of problem, the ``path`` of the argument or block (an entry's whole path), the
    ``provider`` the resource type comes from, and the ``message``: what to do about it."""

    file: Path
    line: int | None
    resource: str | None
    kind: str
    path: str
    provider: str | None
    message: str


@dataclass(frozen=True)
class Report:
    """What a check of one module found: its ``problems``; how many resource blocks were
    ``checked``; how many entries of the exclusions file each hid a gap (``excluded``); how
    many deprecated arguments and blocks are ``left_out``, which is as it should be; the
    ``providers`` of the resources checked, with their versions where known; and
    ``warnings`` of what could not be checked."""

    folder: Path
    problems: tuple[Problem, ...] = ()
    checked: int = 0
    excluded: int = 0
    left_out: int = 0
    providers: Mapping[str, str | None] = field(default_factory=dict)
    warnings: tuple[str, ...] = ()

    @property
    def summary(self) -> str:
        """The check in one line, worded as the script this replaces worded it."""
        return (
            f"schema coverage: {self.checked} resource blocks checked, "
            f"{len(self.problems)} problems, {self.excluded} documented exclusions, "
            f"{self.left_out} deprecated arguments left out"
        )


@dataclass
class _Found:
    """What a check has found so far."""

    problems: list[Problem] = field(default_factory=list)
    reported: dict[str, str] = field(default_factory=dict)  # a problem's kind, by its path
    types: set[str] = field(default_factory=set)
    used: set[str] = field(default_factory=set)
    unchecked: dict[str, int] = field(default_factory=dict)
    checked: int = 0
    left_out: int = 0


def check(folder: Path, schema: Schema) -> Report:
    """Hold every resource in ``folder``'s own ``.tf`` files against ``schema``.

    A resource whose type the schema does not have is not checked, and a warning says so,
    unless it is Terraform's own terraform_data. Folders beneath are not looked in. An
    InputError when the folder has no ``.tf`` file, or one that cannot be read.
    """
    files = sorted(path for path in folder.glob("*.tf") if path.is_file())
    if not files:
        raise InputError(f"{folder} has no .tf files", hint="give a module's own folder")
    exclusions = read_exclusions(folder)
    found = _Found()
    for file in files:
        for resource in _resources(file):
            _check_resource(file, resource, schema, exclusions, found)
    for key in sorted(set(exclusions) - found.used):
        message = _why_stale(key, found, schema)
        found.problems.append(Problem(folder / FILE, None, None, STALE, key, None, message))
    providers = {schema.resources[name].provider for name in found.types}
    return Report(
        folder,
        tuple(found.problems),
        found.checked,
        len(found.used),
        found.left_out,
        {address: schema.versions.get(address) for address in sorted(providers)},
        tuple(_unchecked(kind, count) for kind, count in sorted(found.unchecked.items())),
    )


def _resources(file: Path) -> list[Block]:
    """The resource blocks of ``file``, in the order written."""
    try:
        body = read(file.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError) as exc:
        raise InputError(f"cannot read {file}: {exc}") from None
    except UnreadableError as exc:
        raise InputError(
            f"{file}: {exc}", hint="check it is valid Terraform: terraform validate"
        ) from None
    return [block for block in body.of("resource") if len(block.labels) == 2]


def _check_resource(
    file: Path, resource: Block, schema: Schema, exclusions: Mapping[str, str], found: _Found
) -> None:
    kind, name = resource.labels
    known = schema.resources.get(kind)
    if known is None:
        if kind not in BUILT_IN_TYPES:
            found.unchecked[kind] = found.unchecked.get(kind, 0) + 1
        return
    found.checked += 1
    found.types.add(kind)
    for gap in gaps(known.block, resource):
        key = f"{kind}.{gap.path}"
        if gap.kind == LEFT_OUT:
            found.left_out += 1
        elif gap.kind == MISSING and key in exclusions:
            found.used.add(key)
        else:
            found.reported[key] = gap.kind
            found.problems.append(
                Problem(
                    file,
                    resource.line,
                    f"{kind}.{name}",
                    gap.kind,
                    gap.path,
                    known.provider,
                    _WHAT_TO_DO[gap.kind],
                )
            )


def _unchecked(kind: str, count: int) -> str:
    blocks = "1 resource block" if count == 1 else f"{count} resource blocks"
    return f"{blocks} of type {kind} not checked: the schema has no {kind}"


def _why_stale(key: str, found: _Found, schema: Schema) -> str:
    """Why the entry ``key`` of the exclusions file hides no gap, and what to do."""
    kind, _, path = key.partition(".")
    if key in found.reported:
        problem = found.reported[key]
        fix = _WHAT_TO_DO[problem].rpartition(": ")[2]
        return f"it is excluded, but only what is missing can be, and this is {problem}: {fix}"
    if kind not in found.types:
        return (
            f"it is excluded, but no {kind} is checked in this module: a path starts with "
            "the resource type, and names no resource"
        )
    spec = _in_schema(schema.resources[kind].block, path.split("."))
    if spec is None:
        return f"it is excluded, but {kind} has no such argument or block: check the path"
    if spec.get("deprecated"):
        return "it is excluded, but it is deprecated, and leaving that out is no gap: remove it"
    return _NOT_A_GAP


def _in_schema(block: Mapping[str, Any], steps: list[str]) -> Mapping[str, Any] | None:
    """What a resource's schema has at ``steps``, a path through its nested blocks to an
    argument or a block: None when it has nothing there."""
    for step in steps[:-1]:
        inner = fields.mapping(block.get("block_types")).get(step)
        if inner is None:
            return None
        block = fields.mapping(fields.mapping(inner).get("block"))
    last = steps[-1]
    argument = fields.mapping(block.get("attributes")).get(last)
    if argument is not None:
        return fields.mapping(argument)
    inner = fields.mapping(block.get("block_types")).get(last)
    return None if inner is None else fields.mapping(fields.mapping(inner).get("block"))
