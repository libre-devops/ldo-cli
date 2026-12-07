"""Consumption Logic App workflows: offline checks, offline runs, Azure's own validation,
export.

Ported from the LibreDevOpsHelpers LogicApps module. The offline half checks a
definition against the contract Azure enforces, with no network, and against Logic Apps'
own schema of a definition, corrected (``wdl``), and runs it with mocked results to show
what its expressions produce; the online half reads deployed workflows and asks the
resource provider to validate a definition without deploying it.

Public API::

    from libre_devops_helpers.microsoft.logicapps import check, load, simulate, wdl

    findings = check(load(Path("router.json")), connections=["office365"])
    findings = check(load(Path("router.json")), schema=wdl.schema())
    run = simulate(load(Path("router.json")), trigger={"id": 1}, mocks={"Read": [result]})
"""

from libre_devops_helpers.microsoft.logicapps import action_checks, expressions, wdl
from libre_devops_helpers.microsoft.logicapps.checks import (
    Connection,
    ConnectionReference,
    DeployStep,
    Difference,
    Finding,
    ParameterStatus,
    action_findings,
    check,
    compare,
    connection_references,
    connections_of,
    deploy_order,
    expression_findings,
    parameter_status,
    rewrite_references,
    schema_findings,
    with_parameter_defaults,
)
from libre_devops_helpers.microsoft.logicapps.client import (
    API_VERSION,
    LogicAppsClient,
    Validation,
)
from libre_devops_helpers.microsoft.logicapps.document import (
    SHAPES,
    TOKEN_MARK,
    ActionNode,
    WorkflowDocument,
    action_nodes,
    load,
    parse,
    token_safe_json,
    workflow_name_from,
)
from libre_devops_helpers.microsoft.logicapps.evaluation import EvaluationError, Evaluator
from libre_devops_helpers.microsoft.logicapps.simulate import (
    Simulation,
    Step,
    parameter_values,
    simulate,
)
from libre_devops_helpers.microsoft.resources import Requirement

# ARM access rests on Azure RBAC (Logic App Reader, or Reader), not token scopes.
REQUIREMENTS: tuple[Requirement, ...] = ()

__all__ = [
    "API_VERSION",
    "REQUIREMENTS",
    "SHAPES",
    "TOKEN_MARK",
    "ActionNode",
    "Connection",
    "ConnectionReference",
    "DeployStep",
    "Difference",
    "EvaluationError",
    "Evaluator",
    "Finding",
    "LogicAppsClient",
    "ParameterStatus",
    "Simulation",
    "Step",
    "Validation",
    "WorkflowDocument",
    "action_checks",
    "action_findings",
    "action_nodes",
    "check",
    "compare",
    "connection_references",
    "connections_of",
    "deploy_order",
    "expression_findings",
    "expressions",
    "load",
    "parameter_status",
    "parameter_values",
    "parse",
    "rewrite_references",
    "schema_findings",
    "simulate",
    "token_safe_json",
    "wdl",
    "with_parameter_defaults",
    "workflow_name_from",
]
