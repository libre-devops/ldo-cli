"""Reading Azure Policy aliases from Resource Manager's providers API.

``GET /providers/{namespace}?$expand=resourceTypes/aliases`` gives every resource type of a
provider with its capabilities and aliases. It is read at the tenant, so it needs no
subscription, and any signed-in account may read it.

Public API::

    from libre_devops_helpers.microsoft.policy import PolicyClient

    with PolicyClient.for_profile(profile, tokens) as policy:
        catalogue = policy.aliases(["Microsoft.Storage/storageAccounts"])
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from libre_devops_helpers.core.errors import ApiError, InputError, NotFoundError
from libre_devops_helpers.microsoft.api_clients import ArmServiceClient
from libre_devops_helpers.microsoft.policy.aliases import Catalogue, ResourceType, from_provider

PROVIDERS_API = "2021-04-01"
_NAMESPACE = re.compile(r"[A-Za-z][A-Za-z0-9]*(?:\.[A-Za-z][A-Za-z0-9]*)+")
_TYPE = re.compile(r"[A-Za-z][A-Za-z0-9]*(?:/[A-Za-z][A-Za-z0-9]*)*")


def split_type(name: str) -> tuple[str, str]:
    """A resource type (``Microsoft.Network/virtualNetworks/subnets``) or a namespace alone
    (``Microsoft.Network``) as its namespace and the type within it (empty for all of them).
    Raises ``InputError`` for anything else."""
    namespace, _, rest = name.partition("/")
    if not _NAMESPACE.fullmatch(namespace) or (rest and not _TYPE.fullmatch(rest)):
        raise InputError(
            f"{name!r} is not a resource type or a provider namespace",
            hint="give one such as Microsoft.Storage/storageAccounts, or Microsoft.Storage "
            "for all its types",
        )
    return namespace, rest


class PolicyClient(ArmServiceClient):
    """Azure Policy reads from Resource Manager. Close it (or use ``with``) when done."""

    def provider(self, namespace: str) -> dict[str, object]:
        """The provider ``namespace`` with its resource types and their aliases."""
        found, _ = split_type(namespace)
        try:
            return self.api.get(
                f"/providers/{found}",
                params={"api-version": PROVIDERS_API, "$expand": "resourceTypes/aliases"},
            )
        except ApiError as exc:
            if exc.status == 404:
                raise NotFoundError(
                    f"no resource provider {found}",
                    hint="check the namespace's spelling, such as Microsoft.Network",
                ) from exc
            raise

    def aliases(self, names: Iterable[str]) -> Catalogue:
        """The resource types ``names`` gives (each a type, or a namespace for all its
        types), with their aliases. Raises ``NotFoundError`` for a type its provider lacks."""
        wanted: dict[str, list[str]] = {}
        spelt: dict[str, str] = {}
        for name in names:
            namespace, rest = split_type(name)
            spelt.setdefault(namespace.lower(), namespace)
            types = wanted.setdefault(namespace.lower(), [])
            types.append(f"{namespace}/{rest}" if rest else "")
        catalogue = Catalogue()
        for key, types in wanted.items():
            provider = self.provider(spelt[key])
            chosen = [item for item in types if item]
            whole = len(chosen) < len(types)
            found = from_provider(provider, () if whole else chosen)
            _check_found(chosen, found)
            for item in found:
                catalogue.add(item)
        return catalogue


def _check_found(chosen: list[str], found: list[ResourceType]) -> None:
    names = {item.name.lower() for item in found}
    missing = [name for name in chosen if name.lower() not in names]
    if missing:
        raise NotFoundError(
            f"no resource type {', '.join(missing)}",
            hint="the types of a provider are listed by giving its namespace alone",
        )
