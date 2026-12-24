"""Terraform policies (files ending ``.policy.hcl``) and their tests (``.policytest.hcl``),
checked offline: their layout, what the Libre DevOps standard asks for, tfpolicy's own
validation and tests, and whether a test would notice each policy going wrong. No plan is
read, and nothing here judges one. tfpolicy and terraform are not part of this package: they
are found on PATH. Depends only on ``core`` and the terraform layer. Public API::

    from libre_devops_helpers.terraform import require_formatter, tfpolicy
    from libre_devops_helpers.terraform.policy import Settings, check, find

    tree = find(Path("policies"))  # its tests in tests/, or beside the policies
    tools = {"formatter": require_formatter(), "tfpolicy": tfpolicy()}
    for finding in check(tree, **tools, settings=Settings()).findings:
        print(finding.place, finding.rule, finding.message)
"""

from libre_devops_helpers.terraform.policy.checks import check
from libre_devops_helpers.terraform.policy.files import (
    POLICIES,
    POLICY_ENDING,
    TEST_ENDING,
    Folder,
    Source,
    Tree,
    find,
)
from libre_devops_helpers.terraform.policy.findings import NOT_VALID, UNTESTED, Finding, Report
from libre_devops_helpers.terraform.policy.layout import Laid, format_files, lay_out, unformatted
from libre_devops_helpers.terraform.policy.lint import RULES, lint, require_rules
from libre_devops_helpers.terraform.policy.proof import prove
from libre_devops_helpers.terraform.policy.reader import UnreadableError, read
from libre_devops_helpers.terraform.policy.runs import Settings, run_tests, validate

# Local files, and tools that sign in to nothing.
REQUIREMENTS: tuple[str, ...] = ()

__all__ = [
    "NOT_VALID",
    "POLICIES",
    "POLICY_ENDING",
    "REQUIREMENTS",
    "RULES",
    "TEST_ENDING",
    "UNTESTED",
    "Finding",
    "Folder",
    "Laid",
    "Report",
    "Settings",
    "Source",
    "Tree",
    "UnreadableError",
    "check",
    "find",
    "format_files",
    "lay_out",
    "lint",
    "prove",
    "read",
    "require_rules",
    "run_tests",
    "unformatted",
    "validate",
]
