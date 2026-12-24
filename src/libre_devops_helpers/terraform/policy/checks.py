"""Every check of policies and their tests, in one go."""

from __future__ import annotations

from collections.abc import Sequence

from libre_devops_helpers.core.process import CommandRunner
from libre_devops_helpers.terraform.policy.files import Tree
from libre_devops_helpers.terraform.policy.findings import Report, join
from libre_devops_helpers.terraform.policy.layout import unformatted
from libre_devops_helpers.terraform.policy.lint import lint, require_rules
from libre_devops_helpers.terraform.policy.runs import Settings, run_tests, validate


def check(
    tree: Tree,
    *,
    formatter: CommandRunner,
    tfpolicy: CommandRunner,
    settings: Settings,
    exclude: Sequence[str] = (),
) -> Report:
    """The layout, the standard, tfpolicy's validation, then the tests and what they prove:
    each part whatever those before it found, but no tests of policies that are not valid, as
    tfpolicy would not run them. ``exclude`` is the rules of ``lint`` to leave out."""
    require_rules(exclude)
    parts = [unformatted(formatter, tree), lint(tree, exclude=exclude)]
    valid = validate(tfpolicy, tree, settings)
    parts.append(valid)
    if valid.findings:
        why = "tests not run, because the policies are not valid"
        parts.append(Report(warnings=(why,)))
    else:
        parts.append(run_tests(tfpolicy, tree, settings))
    return join(parts)
