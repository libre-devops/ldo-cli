"""``terraform policy``: Terraform policies and their tests, checked offline. Their layout,
what the Libre DevOps standard asks for, tfpolicy's own validation and tests, and whether a
test would notice each policy going wrong."""

from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any

import typer

from libre_devops_helpers.cli import render
from libre_devops_helpers.cli.exits import ATTENTION, ERROR
from libre_devops_helpers.cli.options import OutputOption, SortOption, UniqueOption, get_runtime
from libre_devops_helpers.cli.render import Output
from libre_devops_helpers.cli.signals import clearing_up
from libre_devops_helpers.core import brand
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.terraform import policy, require_formatter, tfpolicy

policy_app = typer.Typer(
    rich_markup_mode="markdown",
    help="Terraform policies (files ending .policy.hcl) and their tests, checked offline: "
    "their layout, the Libre DevOps standard, tfpolicy's own checks, and whether a test "
    "would notice each policy going wrong.",
    no_args_is_help=True,
)


class Stage(StrEnum):
    """The stages of a Terraform run that tfpolicy judges policies at."""

    PLAN = "plan"
    SETUP = "setup"


def _known_rules(names: list[str] | None) -> list[str]:
    """The rules of an --exclude: a usage error when one is not a rule."""
    try:
        policy.require_rules(names or [])
    except InputError as exc:
        raise typer.BadParameter(str(exc)) from None
    return names or []


def _pairs(values: list[str] | None) -> list[str]:
    """The NAME=VALUE pairs of an --input: a usage error when one is not a pair."""
    for value in values or []:
        name, equals, _value = value.partition("=")
        if not equals or not name.strip():
            raise typer.BadParameter(f"give NAME=VALUE, not {value!r}")
    return values or []


FolderArgument = Annotated[
    Path,
    typer.Argument(
        metavar="[FOLDER]",
        help="The folder of the policies (files ending .policy.hcl). The folders beneath it "
        "are included, apart from hidden and linked ones.",
    ),
]
TestsOption = Annotated[
    Path | None,
    typer.Option(
        "--tests",
        metavar="FOLDER",
        help="The folder of their tests (files ending .policytest.hcl), laid out as the "
        "policies are. Default: tests beside the policies' folder when it holds any, else the "
        "policies' own folder.",
        show_default=False,
    ),
]
StageOption = Annotated[
    Stage,
    typer.Option(
        "--stage",
        help="The stage of a Terraform run to judge the policies at: setup is for module and "
        "provider policies that have to be judged while Terraform initialises.",
    ),
]
ExcludeOption = Annotated[
    list[str] | None,
    typer.Option(
        "--exclude",
        metavar="RULE",
        help=f"A rule to leave out, as {brand.command('terraform policy lint --help')} lists "
        "them. Repeatable.",
        callback=_known_rules,
        show_default=False,
    ),
]
AllowUntestedOption = Annotated[
    bool,
    typer.Option(
        "--allow-untested",
        help="Only warn about policies with no tests, or with a condition or a filter that no "
        "test depends on.",
    ),
]
InputsOption = Annotated[
    list[str] | None,
    typer.Option(
        "--input",
        metavar="NAME=VALUE",
        help="A value for an input of the policies while they are tested. Repeatable.",
        callback=_pairs,
        show_default=False,
    ),
]
InputFileOption = Annotated[
    Path | None,
    typer.Option(
        "--input-file",
        metavar="FILE",
        help="A file of values for the inputs while the policies are tested, each written as "
        "name = value.",
        show_default=False,
    ),
]


def register(terraform_app: typer.Typer) -> None:
    """Add the ``policy`` commands to the ``terraform`` group."""
    terraform_app.add_typer(policy_app, name="policy")


@policy_app.command("check")
def check(
    ctx: typer.Context,
    folder: FolderArgument = policy.POLICIES,
    tests: TestsOption = None,
    stage: StageOption = Stage.PLAN,
    exclude: ExcludeOption = None,
    allow_untested: AllowUntestedOption = False,
    inputs: InputsOption = None,
    input_file: InputFileOption = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Run every check on Terraform policies and their tests, with what they find in one list.

    In this order: fmt --check, lint, validate and test. Each runs whatever those before it
    found, but tests are not run on policies that are not valid.

    Needs tfpolicy, and terraform or OpenTofu's tofu, on PATH. tfpolicy asks the provider
    registry for the schemas of the providers; nothing signs in, and no plan is read.

    Exits 3 when it finds anything, so a pipeline can gate on it, and 1 when it finds nothing
    but could not check every folder.
    """
    settings = policy.Settings(stage.value, tuple(inputs or ()), input_file)
    tree = policy.find(folder, tests)
    runtime = get_runtime(ctx)
    with clearing_up():
        report = policy.check(
            tree,
            formatter=require_formatter(which=runtime.find_command, runner=runtime.command_runner),
            tfpolicy=tfpolicy(which=runtime.find_command, runner=runtime.command_runner),
            settings=settings,
            exclude=exclude or (),
        )
    _show(report, _looked_at(tree), output, allow_untested=allow_untested)


def _lint_help() -> str:
    rules = "\n".join(f"- {name}: {asks}" for name, asks in policy.RULES.items())
    return (
        "Check Terraform policies and their tests against the Libre DevOps standard, most of "
        "which tfpolicy accepts a policy without.\n\n"
        f"The rules, by the names --exclude takes:\n\n{rules}\n\n"
        "The files are only read, so no tool is needed. The standard is at "
        "https://libredevops.org/docs/documents/terraform-policy-standards.\n\n"
        "Exits 3 when a rule is broken."
    )


@policy_app.command("lint", help=_lint_help())
def lint(
    folder: FolderArgument = policy.POLICIES,
    tests: TestsOption = None,
    exclude: ExcludeOption = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Check policies and their tests against the Libre DevOps standard."""
    tree = policy.find(folder, tests)
    _show(policy.lint(tree, exclude=exclude or ()), _looked_at(tree), output)


@policy_app.command("validate")
def validate(
    ctx: typer.Context,
    folder: FolderArgument = policy.POLICIES,
    stage: StageOption = Stage.PLAN,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Run tfpolicy validate on every folder that holds Terraform policies.

    tfpolicy reads one folder at a time, never looks below it, and passes a folder with no
    policies in it; here that is an error. What it says of a folder that fails goes to stderr.

    Needs tfpolicy on PATH, which asks the provider registry for the schemas of the providers.
    Exits 3 when any policy is not valid.
    """
    settings = policy.Settings(stage.value)
    tree = policy.find(folder)
    runtime = get_runtime(ctx)
    tool = tfpolicy(which=runtime.find_command, runner=runtime.command_runner)
    _show(policy.validate(tool, tree, settings), _looked_at(tree, tests=False), output)


@policy_app.command("test")
def run_tests(
    ctx: typer.Context,
    folder: FolderArgument = policy.POLICIES,
    tests: TestsOption = None,
    stage: StageOption = Stage.PLAN,
    allow_untested: AllowUntestedOption = False,
    inputs: InputsOption = None,
    input_file: InputFileOption = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Run tfpolicy test on every folder that holds Terraform policies, then check that the
    tests would notice each policy going wrong.

    tfpolicy passes a folder with no tests, and a test that expects a failure and gets it from
    another policy. So once a folder's tests pass, they are run again in a copy: with each
    condition fixed to true, then to false, and each filter to true, one at a time. Tests that
    still pass depend on none of it, and that is a finding. The files themselves are never
    changed.

    Needs tfpolicy on PATH, which asks the provider registry for the schemas of the providers.
    Exits 3 when a test fails, never runs, or is missing, and 1 when it finds none of these but
    could not check every folder.
    """
    settings = policy.Settings(stage.value, tuple(inputs or ()), input_file)
    tree = policy.find(folder, tests)
    runtime = get_runtime(ctx)
    tool = tfpolicy(which=runtime.find_command, runner=runtime.command_runner)
    with clearing_up():
        report = policy.run_tests(tool, tree, settings)
    _show(report, _looked_at(tree), output, allow_untested=allow_untested)


@policy_app.command("fmt")
def fmt(
    ctx: typer.Context,
    folder: FolderArgument = policy.POLICIES,
    tests: TestsOption = None,
    check: Annotated[
        bool,
        typer.Option("--check", help="Change nothing: say which would change, and exit 3 if any."),
    ] = False,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Give Terraform policies and their tests the layout of terraform fmt, which passes over
    them.

    terraform fmt is terraform's, or OpenTofu's tofu when terraform is not on PATH. When it
    cannot read a file, none is changed. --check changes nothing and exits 3 when a file is
    not formatted, for a pipeline.
    """
    tree = policy.find(folder, tests)
    runtime = get_runtime(ctx)
    tool = require_formatter(which=runtime.find_command, runner=runtime.command_runner)
    with clearing_up():
        found = policy.format_files(tool, tree, write=not check)
    states = ["formatted" if item.formatted else _changed(check) for item in found]
    render.emit(
        output,
        ["FILE", "STATE"],
        [
            [str(item.path), (state, "yellow" if state == "not formatted" else "green")]
            for item, state in zip(found, states, strict=True)
        ],
        [
            {"file": str(item.path), "state": state}
            for item, state in zip(found, states, strict=True)
        ],
    )
    other = sum(1 for item in found if not item.formatted)
    if not check:
        render.note(f"changed {other} of {len(found)}; the rest were formatted")
        return
    render.note(f"{other} of {len(found)} not formatted" + (": run without --check" * bool(other)))
    if other:
        raise typer.Exit(ATTENTION)


def _changed(check: bool) -> str:
    return "not formatted" if check else "changed"


def _show(
    report: policy.Report, looked_at: str, output: Output, *, allow_untested: bool = False
) -> None:
    """What was found, a row each, then the warnings, what was looked at, and what could not
    be checked. Exits 3 when anything was found, apart from what ``allow_untested`` makes a
    warning, and 1 when nothing was but not all could be checked."""
    for words in filter(None, report.said):  # a tool may fail without a word
        render.tool_output(words)
    allowed = policy.UNTESTED if allow_untested else frozenset()
    found = [finding for finding in report.findings if finding.rule not in allowed]
    render.emit(
        output,
        ["FILE", "RULE", "MESSAGE"],
        [[finding.place, (finding.rule, "yellow"), finding.message] for finding in found],
        [_record(finding) for finding in found],
    )
    for warning in report.warnings:
        render.warn(warning)
    for finding in report.findings:
        if finding.rule in allowed:
            render.warn(f"{finding.place}: {finding.message}")
    render.note(
        f"looked at {looked_at}: {_count(len(found), 'finding') if found else 'no findings'}"
    )
    for error in report.errors:
        render.error(str(error), error.hint)
    if found or report.errors:
        raise typer.Exit(ATTENTION if found else ERROR)


def _record(finding: policy.Finding) -> dict[str, Any]:
    return {
        "check": finding.check,
        "file": str(finding.path),
        "line": finding.line,
        "rule": finding.rule,
        "message": finding.message,
    }


def _looked_at(tree: policy.Tree, *, tests: bool = True) -> str:
    """How many folders, policies and test files there are, such as "1 folder, 7 policies and
    2 test files"."""
    policies = sum(len(source.policies) for folder in tree.folders for source in folder.policies)
    counts = [_count(len(tree.folders), "folder"), _count(policies, "policy", "policies")]
    if tests:
        counts.append(_count(sum(source.is_test for source in tree.sources.values()), "test file"))
    return f"{', '.join(counts[:-1])} and {counts[-1]}"


def _count(number: int, one: str, many: str = "") -> str:
    return f"{number} {one if number == 1 else many or f'{one}s'}"
