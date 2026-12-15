"""Privileged Identity Management: eligible and active roles, requests, approvals, settings.

Covers the three PIM areas in one shape: Azure resource roles (through Azure Resource
Manager), Entra roles and PIM for Groups (through Microsoft Graph). Depends only on
``core`` and the shared Microsoft layer. Every call reads but a client's ``change``, which
sends the request that activates or deactivates a role of the signed-in user's own
(``changes`` plans it). Nothing here assigns a role or approves a request.

Public API::

    from libre_devops_helpers.microsoft.pim import AzurePimClient, GraphPimClient, changes

    with AzurePimClient.for_profile(profile, tokens) as azure:
        eligible = azure.eligible()                    # the signed-in user's
    with GraphPimClient.for_profile(profile, tokens) as graph:
        pending = graph.role_requests(approver=True)   # waiting on the signed-in user
        asked = changes.Asked(reason="Reviewing sign-in logs")
        plans = [
            changes.plan(standing, asked, principal_id=me, now=now)
            for standing in graph.role_standings(["Global Reader"])
        ]
        outcomes, stopped = changes.carry_out(graph, plans, write=False)   # only says
"""

from libre_devops_helpers.microsoft.pim import changes
from libre_devops_helpers.microsoft.pim.azure import AzurePimClient
from libre_devops_helpers.microsoft.pim.entra import GraphPimClient
from libre_devops_helpers.microsoft.pim.models import (
    AREAS,
    Area,
    PimAssignment,
    PimRequest,
    PimSettings,
)
from libre_devops_helpers.microsoft.pim.permissions import REQUIREMENTS
from libre_devops_helpers.microsoft.pim.rules import settings_from_rules
from libre_devops_helpers.microsoft.pim.standing import Standing

__all__ = [
    "AREAS",
    "REQUIREMENTS",
    "Area",
    "AzurePimClient",
    "GraphPimClient",
    "PimAssignment",
    "PimRequest",
    "PimSettings",
    "Standing",
    "changes",
    "settings_from_rules",
]
