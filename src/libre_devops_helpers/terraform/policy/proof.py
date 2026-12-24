"""Whether a test would notice a policy going wrong.

tfpolicy passes tests that prove nothing, such as one that expects a failure and gets it from
another policy. So once the tests of a folder pass, each condition is fixed to true and then
to false, and each filter to true, one at a time in a copy, and the tests have to fail each
time. A change they pass is something no test depends on.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
from collections.abc import Callable, Iterable, Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from libre_devops_helpers.core.errors import CommandError, InputError
from libre_devops_helpers.core.process import Outcome
from libre_devops_helpers.terraform.policy.files import Folder, Source
from libre_devops_helpers.terraform.policy.findings import (
    CONDITION_CAN_BE_FALSE,
    CONDITION_CAN_BE_TRUE,
    ENFORCES_NOTHING,
    FILTER_CAN_BE_TRUE,
    TEST,
    Finding,
)
from libre_devops_helpers.terraform.policy.reader import Block, Value
from libre_devops_helpers.terraform.policy.scratch import scratch

# Runs the tests in the second folder on the policies in the first.
RunTests = Callable[[Path, Path], Outcome]
# A value in a policy file, and what is written in its place.
Change = tuple[Value, str]
# How many copies are tested at once: each run waits on the provider registry far longer than
# it works.
_WORKERS = 8
# What tfpolicy ends the line of a test it judged with. It may cut the line after the dots.
_JUDGED = re.compile(r"\.\.\.\s+(pass|fail)\b")
_MESSAGES = ("error_message", "info_message")


@dataclass(frozen=True)
class _Fix:
    """What an expression is fixed to, and what is wrong when no test fails for that: the rule
    and the message. An expression that is that value already is not tried: ``written`` is the
    message when that is wrong by itself, and empty when it is not."""

    value: str
    rule: str
    message: str
    written: str = ""


_CONDITION = (
    _Fix(
        "true",
        CONDITION_CAN_BE_TRUE,
        "no test depends on the condition of '{name}' failing. Add one with "
        "expect_failure = true that breaks it and nothing else, or give the policy a file and "
        "tests of its own if another always fails with it.",
        written="the condition of '{name}' is always true, so it can never fail. Write what it "
        "has to check.",
    ),
    # A condition written as false is a ban, which nothing has to meet.
    _Fix(
        "false",
        CONDITION_CAN_BE_FALSE,
        "no test depends on the condition of '{name}' passing. Add one that meets it.",
    ),
)
# A filter written as true leaves nothing out, as a policy without one does.
_FILTER = (
    _Fix(
        "true",
        FILTER_CAN_BE_TRUE,
        "no test depends on the filter of '{name}'. Add one it leaves out that would fail "
        "without it.",
    ),
)


@dataclass(frozen=True)
class _Doubt:
    """What may be wrong with the tests: the ``finding`` it is if they still pass with the
    ``change`` made to the policy file at ``path``. With no change, it is one already."""

    finding: Finding
    path: Path
    change: Change | None = None


def prove(folder: Folder, run: RunTests) -> list[Finding]:
    """What no test of ``folder`` depends on, in the order of its files and their text. Its
    tests have to have passed. An error when they do not pass in a copy too, or could not be
    run in one, as then a run that fails would prove nothing.
    """
    doubts = [doubt for source in folder.policies for doubt in _doubts(source)]
    control = _run_copy(folder, run)
    if control.code:
        raise CommandError(
            "the tests pass where they are but not in a copy, so what they prove cannot be "
            f"checked: {control.text}",
            hint="they may read a file that is neither a policy, a test nor a plugin",
        )
    judged = _JUDGED.search(control.out)

    def unnoticed(doubt: _Doubt) -> bool:
        if doubt.change is None:
            return True
        outcome = _run_copy(folder, run, doubt)
        if outcome.code and judged and not _JUDGED.search(outcome.out):
            raise CommandError(
                "tfpolicy could not run the tests in a copy, so what they prove cannot be "
                f"checked: {outcome.text}",
                hint="put right what it says, and run it again: it asks the provider registry "
                "each time",
            )
        return outcome.code == 0

    with ThreadPoolExecutor(max_workers=_WORKERS) as pool:
        left = list(pool.map(unnoticed, doubts))
    return [doubt.finding for doubt, found in zip(doubts, left, strict=True) if found]


def _run_copy(folder: Folder, run: RunTests, doubt: _Doubt | None = None) -> Outcome:
    """The tests of ``folder`` run in a copy of it, with the change of ``doubt`` made. Each
    file is as far from the others as it was, for the paths that lead from one to another."""
    plugins = [file for source in (*folder.policies, *folder.tests) for file in _plugins(source)]
    with scratch(programs=bool(plugins)) as below:
        for file in dict.fromkeys([*folder.files, *plugins]):
            _copy(file, _place(below, file))
        for source in folder.policies:
            changes = list(_silenced(source))
            if doubt is not None and doubt.change is not None and doubt.path == source.path:
                changes.append(doubt.change)
            _place(below, source.path).write_bytes(_changed(source.text, changes).encode("utf-8"))
        return run(_place(below, folder.path), _place(below, folder.tests_path))


def _place(below: Path, path: Path) -> Path:
    """Where the copy of a file or a folder goes: its full path again, under ``below``."""
    full = Path(os.path.abspath(path))
    return below.joinpath(re.sub(r"\W", "", full.drive), *full.parts[1:])


def _copy(file: Path, to: Path) -> None:
    """A copy that can be run, if the file can, and changed and removed, even if it cannot."""
    to.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(file, to)
    to.chmod(file.stat().st_mode | stat.S_IWUSR)


def _plugins(source: Source) -> Iterator[Path]:
    """The plugins a file names by a path, which starts from the folder the file is in."""
    for block in source.body.of("policy", "policytest"):
        for plugins in block.of("plugins"):
            for plugin in plugins.attributes.values():
                named = plugin.string("source")
                if named and not os.path.isabs(named):
                    file = Path(os.path.normpath(source.path.parent / named))
                    if file.is_file():
                        yield file


def _silenced(source: Source) -> Iterator[Change]:
    """Each message of the policies made to say nothing. One that reads what a mock leaves out
    is an error of its own, which would pass for a test that fails. It keeps its line ends, so
    that what tfpolicy says of a line stays true."""
    for block in source.body.all_blocks():
        for name in _MESSAGES:
            if block.type == "enforce" and name in block.attributes:
                message = block.attributes[name]
                yield message, '"-"' + "\n" * message.text.count("\n")


def _changed(text: str, changes: Iterable[Change]) -> str:
    """``text`` with every change made, the last first, so that the places of the others stay
    right."""
    for value, written in sorted(changes, key=lambda change: change[0].start, reverse=True):
        text = text[: value.start] + written + text[value.end :]
    return text


def _doubts(source: Source) -> Iterator[_Doubt]:
    """Every doubt about the tests of a policy file, in the order of its text."""
    if source.error is not None:
        raise InputError(
            f"cannot read {source.path}: {source.error}",
            hint="what its tests prove cannot be checked until it can be read",
        )
    for policy in source.policies:
        fixes: list[tuple[Value, Sequence[_Fix]]] = [
            (enforce.attributes["condition"], _CONDITION)
            for enforce in policy.of("enforce")
            if "condition" in enforce.attributes
        ]
        if not fixes:
            message = (
                f"'{policy.name}' enforces nothing, so there is nothing to prove. "
                "Give it an enforce block."
            )
            finding = Finding(TEST, source.path, policy.line, ENFORCES_NOTHING, message)
            yield _Doubt(finding, source.path)
        if "filter" in policy.attributes:
            fixes.append((policy.attributes["filter"], _FILTER))
        for value, ways in sorted(fixes, key=lambda pair: pair[0].start):
            yield from _doubts_about(source, policy, value, ways)


def _doubts_about(
    source: Source, policy: Block, value: Value, fixes: Sequence[_Fix]
) -> Iterator[_Doubt]:
    written = value.bare.strip("() \t\r\n")  # brackets around the whole of it say nothing
    for fix in fixes:
        change = None if written == fix.value else (value, fix.value)
        message = fix.message if change else fix.written
        if message:
            message = message.format(name=policy.name)
            finding = Finding(TEST, source.path, value.line, fix.rule, message)
            yield _Doubt(finding, source.path, change)
