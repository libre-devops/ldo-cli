"""What the checks find: one line each, with the check it comes from, the file or folder, the
line, a name to look it up or leave it out by, and what to do about it."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from libre_devops_helpers.core.errors import LdoError

# The checks, in the order they run.
FMT = "fmt"
LINT = "lint"
VALIDATE = "validate"
TEST = "test"

# What they find, apart from the rules of ``lint``.
NOT_FORMATTED = "not_formatted"
NOT_VALID = "not_valid"
TESTS_FAIL = "tests_fail"
NO_TESTS = "no_tests"
TESTS_NEVER_RUN = "tests_never_run"
CONDITION_CAN_BE_TRUE = "condition_can_be_true"
CONDITION_CAN_BE_FALSE = "condition_can_be_false"
FILTER_CAN_BE_TRUE = "filter_can_be_true"
ENFORCES_NOTHING = "enforces_nothing"

# Those that say a policy has no test, or none that would notice it going wrong.
UNTESTED = frozenset(
    {
        NO_TESTS,
        CONDITION_CAN_BE_TRUE,
        CONDITION_CAN_BE_FALSE,
        FILTER_CAN_BE_TRUE,
        ENFORCES_NOTHING,
    }
)


@dataclass(frozen=True)
class Finding:
    """One thing found: the ``check`` that found it, the ``path`` of the file, or of the
    folder when it is about a whole folder, the ``line`` (None when it is about the whole of
    either), the ``rule``, and the ``message``: what is wrong, and what to do."""

    check: str
    path: Path
    line: int | None
    rule: str
    message: str

    @property
    def place(self) -> str:
        """Where it is: the path, with ``:line`` after it when there is one."""
        return str(self.path) if self.line is None else f"{self.path}:{self.line}"


@dataclass(frozen=True)
class Report:
    """What a check found; what the tool it ran ``said`` each time it failed; the ``errors``
    of folders that could not be checked, while the others were; and the ``warnings`` of what
    was left out, none of which is a finding."""

    findings: tuple[Finding, ...] = ()
    said: tuple[str, ...] = ()
    errors: tuple[LdoError, ...] = ()
    warnings: tuple[str, ...] = ()


def join(reports: Sequence[Report]) -> Report:
    """All of ``reports`` in one, in their order."""
    return Report(
        tuple(finding for report in reports for finding in report.findings),
        tuple(said for report in reports for said in report.said),
        tuple(error for report in reports for error in report.errors),
        tuple(warning for report in reports for warning in report.warnings),
    )
