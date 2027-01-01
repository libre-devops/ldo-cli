"""Whether a module exposes all its providers offer: every resource in the module's own
``.tf`` files held against the provider schema, for the arguments and nested blocks it never
sets, the deprecated ones it still sets, those the provider does not have, and a timeouts
block it could have and has not. The gaps left on purpose are listed, each with its reason,
in the module's ``.schema-coverage.yaml``, and an entry that is no gap any more is found too.
The files are only read. terraform is not part of this package: it is found on PATH, and only
asked for the schema of a folder that is initialised already. Depends only on ``core`` and
the terraform layer. Public API::

    from libre_devops_helpers.terraform import require_formatter
    from libre_devops_helpers.terraform.coverage import check, dump_schema, load_schema

    schema = load_schema(Path(".ldo/schema.json"))  # or dump_schema(require_formatter(), folder)
    report = check(Path("."), schema)
    for problem in report.problems:
        print(problem.file, problem.resource, problem.kind, problem.path)
    print(report.summary)
"""

from libre_devops_helpers.terraform.coverage.checks import STALE, Problem, Report, check
from libre_devops_helpers.terraform.coverage.exclusions import FILE, read_exclusions
from libre_devops_helpers.terraform.coverage.gaps import (
    DEPRECATED,
    LEFT_OUT,
    MISSING,
    NO_TIMEOUTS,
    UNKNOWN,
    Gap,
    gaps,
)
from libre_devops_helpers.terraform.coverage.schema import (
    Resource,
    Schema,
    dump_schema,
    load_schema,
    locked_versions,
    read_schema,
)

# Local files, and terraform asked only for a schema it already holds.
REQUIREMENTS: tuple[str, ...] = ()

__all__ = [
    "DEPRECATED",
    "FILE",
    "LEFT_OUT",
    "MISSING",
    "NO_TIMEOUTS",
    "REQUIREMENTS",
    "STALE",
    "UNKNOWN",
    "Gap",
    "Problem",
    "Report",
    "Resource",
    "Schema",
    "check",
    "dump_schema",
    "gaps",
    "load_schema",
    "locked_versions",
    "read_exclusions",
    "read_schema",
]
