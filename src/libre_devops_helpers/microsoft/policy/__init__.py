"""Azure Policy: evaluating a definition against a resource offline, and the aliases that
evaluating needs.

Depends only on ``core`` and the shared Microsoft layer. The providers API that gives the
aliases rests on Resource Manager access, so there are no token scope requirements to
declare. Public API::

    from libre_devops_helpers.microsoft.policy import PolicyClient, aliases, definitions
    from libre_devops_helpers.microsoft.policy.evaluation import Settings, evaluate
    from libre_devops_helpers.microsoft.policy.resources import Resource

    with PolicyClient.for_profile(profile, tokens) as policy:
        aliases.write(Path("aliases.json"), policy.aliases(["Microsoft.Storage"]))
    definition = definitions.load(Path("deny-public-access.json"))
    values = definitions.resolve_parameters(definition, {"effect": "Deny"})
    settings = Settings(values, aliases.read(Path("aliases.json")), datetime.now(UTC))
    result = evaluate(definition, Resource.from_json(data), settings)
"""

from libre_devops_helpers.microsoft.policy.client import PolicyClient
from libre_devops_helpers.microsoft.resources import Requirement

REQUIREMENTS: tuple[Requirement, ...] = ()

__all__ = ["REQUIREMENTS", "PolicyClient"]
