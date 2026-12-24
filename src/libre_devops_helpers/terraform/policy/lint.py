"""What the Libre DevOps standard for Terraform policies asks for, most of which tfpolicy
accepts a policy without: https://libredevops.org/docs/documents/terraform-policy-standards.
The files are only read, so no tool is needed."""

from __future__ import annotations

import os
import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.terraform.policy.files import (
    JSON_ENDINGS,
    POLICY_ENDING,
    TEST_ENDING,
    Source,
    Tree,
)
from libre_devops_helpers.terraform.policy.findings import LINT, Finding, Report
from libre_devops_helpers.terraform.policy.reader import Block, Body, Value

# Each rule, and what it asks for.
RULES = {
    "enforce_missing": "a policy has an enforce block, or it does nothing",
    "error_message_missing": "an enforce block has an error_message, which tells whoever it "
    "stops why",
    "enforcement_level_missing": "a policy says its enforcement_level; without one, the level "
    "is mandatory",
    "provider_missing": "a file with resource or provider policies says which providers they "
    "are for",
    "provider_version_open": "a provider has a source, and a version with a lowest and a highest",
    "input_incomplete": "an input has a type, a description and a default",
    "name_not_snake_case": "policies, inputs, locals and mocks are named in snake_case",
    "targets_missing": "a test file says which policies it tests, or every one in the folder "
    "judges it",
    "target_unknown": "a target is the whole name of a policy file that is there, because a "
    "folder or part of a name matches others too",
    "mock_repeated": "two mocks of one type in a file do not share a name",
    "mock_never_runs": "a mock that expects a failure is not skipped, or it is never judged",
    "file_not_read": "a policy or test file is HCL and has the exact ending, or it is passed over",
    "file_unreadable": "a policy or test file is HCL that can be read",
}

_SNAKE_CASE = re.compile(r"[a-z][a-z0-9]*(_[a-z0-9]+)*")
_MOCKS = ("resource", "data", "module", "provider")
_NO_TARGETS = re.compile(r"\[\s*\]|null")
_STRING = re.compile(r'"([^"]*)"')
# The parts of a version that give it a lowest and a highest. An exact one gives both, and so
# does ~> 5.0; ~> 5 has no highest, as its last number is the one that may go up.
_LOWEST = re.compile(r"\s*(>|~>|=|v?\d)")
_HIGHEST = re.compile(r"\s*(<|~>\s*v?\d+\.|=|v?\d)")


@dataclass(frozen=True)
class _Fault:
    """A rule broken in a file: where in its text, on which line, and what is wrong."""

    rule: str
    start: int
    line: int
    message: str


def lint(tree: Tree, *, exclude: Sequence[str] = ()) -> Report:
    """Every place a rule is broken, file by file in the order of the text, apart from the
    rules in ``exclude``, with a warning for each linked folder, as nothing looks in it. An
    InputError when there is no such rule."""
    require_rules(exclude)
    findings: list[Finding] = []
    for path in tree.files:
        source = tree.sources.get(path)
        if source is None:
            findings.append(Finding(LINT, path, None, "file_not_read", _not_read(path)))
            continue
        findings += [
            Finding(LINT, path, fault.line, fault.rule, fault.message)
            for fault in sorted(_faults(source, tree), key=lambda fault: fault.start)
        ]
    return Report(
        tuple(finding for finding in findings if finding.rule not in exclude),
        warnings=tuple(
            f"{link} is a link, which is not followed, so nothing in it is checked."
            for link in tree.links
        ),
    )


def require_rules(names: Sequence[str]) -> None:
    """An InputError that names every rule, when any of ``names`` is not one."""
    unknown = [name for name in names if name not in RULES]
    if unknown:
        raise InputError(f"Unknown rule: {', '.join(unknown)}. The rules are {', '.join(RULES)}")


def _not_read(path: Path) -> str:
    if path.name.endswith(JSON_ENDINGS):
        return "write it in HCL, because tfpolicy reads it but these checks do not"
    return f"name it {POLICY_ENDING} or {TEST_ENDING}, or it is passed over"


def _faults(source: Source, tree: Tree) -> Iterator[_Fault]:
    if source.error is not None:
        yield _Fault("file_unreadable", 0, source.error.line, source.error.reason)
        return
    body = source.body
    if source.is_test:
        yield from _targets(body, tree.policies_for(source.path))
        yield from _mocks(body)
    else:
        yield from _policies(source)
        yield from _inputs(body)
        yield from _providers(body)
    yield from _locals(body)


def _policies(source: Source) -> Iterator[_Fault]:
    for policy in source.policies:
        yield from _name(policy.type, policy.name, policy)
        if "enforcement_level" not in policy.attributes:
            yield _fault(
                "enforcement_level_missing",
                policy,
                f"'{policy.name}' does not say its enforcement_level, so it is mandatory",
            )
        enforces = policy.of("enforce")
        if not enforces:
            yield _fault(
                "enforce_missing",
                policy,
                f"'{policy.name}' has no enforce block, so it does nothing",
            )
        for enforce in enforces:
            if "error_message" not in enforce.attributes:
                yield _fault(
                    "error_message_missing",
                    enforce,
                    f"'{policy.name}' does not say what is wrong when it fails",
                )


def _inputs(body: Body) -> Iterator[_Fault]:
    for block in body.of("input"):
        yield from _name("input", block.name, block)
        missing = [
            name for name in ("type", "description", "default") if name not in block.attributes
        ]
        if missing:
            message = f"input '{block.name}' has no {' or '.join(missing)}"
            yield _fault("input_incomplete", block, message)


def _locals(body: Body) -> Iterator[_Fault]:
    for block in body.all_blocks():
        if block.type == "locals":
            for name, value in block.attributes.items():
                yield from _name("local", name, value)


def _providers(body: Body) -> Iterator[_Fault]:
    required = [block for policy in body.of("policy") for block in policy.of("required_providers")]
    judged = body.of("resource_policy", "provider_policy")
    if judged and not any(block.attributes for block in required):
        yield _fault(
            "provider_missing",
            judged[0],
            "say which providers these policies are for, in policy { required_providers { } }",
        )
    for block in required:
        for name, value in block.attributes.items():
            if not _is_closed(value):
                message = (
                    f"give {name} a source and a version closed at both ends, "
                    'such as ">= 5.0.0, < 6.0.0"'
                )
                yield _fault("provider_version_open", value, message)


def _is_closed(provider: Value) -> bool:
    """Whether a provider has a source, and a version with a lowest and a highest."""
    ends = (provider.string("version") or "").split(",")
    closed = any(map(_LOWEST.match, ends)) and any(map(_HIGHEST.match, ends))
    return closed and bool(provider.string("source"))


def _targets(body: Body, policies: Path) -> Iterator[_Fault]:
    """``policies`` is the folder that targets start from."""
    lists = [
        block.attributes["targets"]
        for block in body.of("policytest")
        if "targets" in block.attributes
    ]
    if all(_NO_TARGETS.fullmatch(targets.bare) for targets in lists):
        message = 'say which policies this tests: policytest { targets = ["name.policy.hcl"] }'
        yield _Fault("targets_missing", 0, 1, message)
    for targets in lists:
        for target in _STRING.findall(targets.bare):
            if not _is_policy_file(policies, target):
                message = (
                    f"there is no policy file '{target}'; "
                    "a target starts from the folder of the policies"
                )
                yield _fault("target_unknown", targets, message)


def _is_policy_file(policies: Path, target: str) -> bool:
    """Whether ``target`` is the name of a policy file that is there, capitals included even
    where the file system takes a file by any."""
    path = Path(os.path.normpath(policies / target))
    try:
        there = path.name in os.listdir(path.parent)
    except (OSError, ValueError):  # no such folder, or a name no file can have
        return False
    return there and path.name.endswith(POLICY_ENDING) and path.is_file()


def _mocks(body: Body) -> Iterator[_Fault]:
    seen: set[str] = set()
    for mock in body.of(*_MOCKS):
        yield from _name(mock.type, mock.name, mock)
        whole = " ".join([mock.type, *mock.labels])
        if whole in seen:
            yield _fault("mock_repeated", mock, f"there is another {whole} above")
        seen.add(whole)
        if _is_set(mock, "skip") and _is_set(mock, "expect_failure"):
            message = f"{whole} is skipped, so the failure it expects is never looked for"
            yield _fault("mock_never_runs", mock, message)


def _is_set(mock: Block, name: str) -> bool:
    return name in mock.attributes and mock.attributes[name].bare != "false"


def _name(kind: str, name: str, place: Block | Value) -> Iterator[_Fault]:
    if not _SNAKE_CASE.fullmatch(name):
        yield _fault("name_not_snake_case", place, f"{kind} '{name}' is not in snake_case")


def _fault(rule: str, place: Block | Value, message: str) -> _Fault:
    return _Fault(rule, place.start, place.line, message)
