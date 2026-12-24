"""tfpolicy run on each folder of policies. It judges the policies and mocks of them, never a
plan. What it prints is for people, so its exit code says how a run ended, and its text is
passed on as it is."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from libre_devops_helpers.core.errors import CommandError, InputError, LdoError
from libre_devops_helpers.core.process import CommandRunner, Outcome
from libre_devops_helpers.terraform.policy.files import TEST_ENDING, Folder, Tree
from libre_devops_helpers.terraform.policy.findings import (
    NO_TESTS,
    NOT_VALID,
    TEST,
    TESTS_FAIL,
    TESTS_NEVER_RUN,
    VALIDATE,
    Finding,
    Report,
)
from libre_devops_helpers.terraform.policy.proof import prove


@dataclass(frozen=True)
class Settings:
    """What tfpolicy is told: the ``stage`` to judge the policies for, ``plan`` or ``setup``,
    and values for their inputs, which only the tests take: each a ``NAME=VALUE``, or in a
    file. An InputError when the file is not there, as tfpolicy says nothing about that."""

    stage: str = "plan"
    inputs: tuple[str, ...] = ()
    input_file: Path | None = None

    def __post_init__(self) -> None:
        if self.input_file is not None and not self.input_file.is_file():
            what = "not a file" if self.input_file.exists() else "no such file"
            raise InputError(
                f"{what}: {self.input_file}",
                hint="name a file of values for the inputs; tfpolicy ignores one that is not there",
            )


def validate(tool: CommandRunner, tree: Tree, settings: Settings) -> Report:
    """``tfpolicy validate`` on each folder of policies."""
    findings: list[Finding] = []
    said: list[str] = []
    for folder in tree.folders:
        outcome = tool.attempt(
            "validate", f"--policies={folder.path}", f"--evaluation-stage={settings.stage}"
        )
        if outcome.code:
            said.append(outcome.text)
            message = (
                f"policies are not valid, or could not be checked (exit {outcome.code}). "
                "Put right what tfpolicy says."
            )
            findings.append(Finding(VALIDATE, folder.path, None, NOT_VALID, message))
    return Report(tuple(findings), tuple(said))


def run_tests(tool: CommandRunner, tree: Tree, settings: Settings) -> Report:
    """``tfpolicy test`` on each folder of policies; for one whose tests pass, whether they
    would notice a policy going wrong; and the tests that no folder of policies has. When what
    the tests of a folder prove cannot be checked, that is one of the report's errors, and the
    others are checked."""
    options = [f"--evaluation-stage={settings.stage}"]
    options += [f"--input={pair}" for pair in settings.inputs]
    if settings.input_file is not None:
        options.append(f"--input-file={settings.input_file}")

    def run(policies: Path, tests: Path) -> Outcome:
        return tool.attempt("test", f"--policies={policies}", f"--tests={tests}", *options)

    findings: list[Finding] = []
    said: list[str] = []
    errors: list[LdoError] = []
    for folder in tree.folders:
        if not folder.tests:
            findings.append(_without_tests(folder, tree))
            continue
        outcome = run(folder.path, folder.tests_path)
        if outcome.code:
            said.append(outcome.text)
            message = (
                f"tests fail, or could not be run (exit {outcome.code}). "
                "Put right what tfpolicy says."
            )
            findings.append(Finding(TEST, folder.path, None, TESTS_FAIL, message))
            continue
        try:
            findings += prove(folder, run)
        except LdoError as exc:
            errors.append(CommandError(f"{folder.path}: {exc}", hint=exc.hint))
    return Report((*findings, *_never_run(tree)), tuple(said), tuple(errors))


def _without_tests(folder: Folder, tree: Tree) -> Finding:
    what = f"Add a file ending {TEST_ENDING} in {folder.tests_path}."
    for link in tree.links:
        if folder.tests_path.is_relative_to(link):
            what = f"{link} is a link, which is not followed."
    message = f"there are no tests for these policies. {what}"
    return Finding(TEST, folder.path, None, NO_TESTS, message)


def _never_run(tree: Tree) -> list[Finding]:
    """A finding for each test file that belongs to no folder of policies."""
    place = f"to the same place below {tree.tests_root} as its policies have below {tree.root}"
    if tree.tests_root == tree.root:
        place = "beside the policies it tests"
    message = f"it belongs to no folder of policies, so it never runs. Move it {place}."
    return [Finding(TEST, stray.path, None, TESTS_NEVER_RUN, message) for stray in tree.strays]
