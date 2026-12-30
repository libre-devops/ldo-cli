"""AWS Account Management: what an account is set up to use."""

from __future__ import annotations

from typing import Any, Self

import requests

from libre_devops_helpers.aws.account.models import Region
from libre_devops_helpers.aws.clients import AwsServiceClient
from libre_devops_helpers.aws.credentials import CredentialSource
from libre_devops_helpers.aws.regions import STANDARD, partition, require_region
from libre_devops_helpers.core import fields
from libre_devops_helpers.core.errors import ConfigError

# The most regions AWS gives in one reply.
PAGE = 50
_PARTITIONS = (STANDARD, "aws-cn")


class AccountClient(AwsServiceClient):
    """Reads the account API, which has one address for a whole partition."""

    SERVICE = "account"
    API_NAME = "AWS Account Management"
    GLOBAL = True

    @classmethod
    def create(
        cls,
        credentials: CredentialSource,
        region: str,
        *,
        verify: bool | str = True,
        session: requests.Session | None = None,
    ) -> Self:
        """A client for the partition ``region`` is in. GovCloud has no account API."""
        found = partition(require_region(region))
        if found not in _PARTITIONS:
            raise ConfigError(
                f"AWS has no account API in the {found} partition, so its regions cannot be listed",
                hint="name the region to use with --region",
            )
        return super().create(credentials, region, verify=verify, session=session)

    def regions(self) -> list[Region]:
        """Every region of the partition, with whether the account may use it."""
        found: list[Region] = []
        token = ""
        while True:
            payload: dict[str, Any] = {"MaxResults": PAGE}
            if token:
                payload["NextToken"] = token
            reply = self.post("/listRegions", payload)
            found += [Region.from_json(item) for item in fields.items(reply.get("Regions"))]
            token = fields.text(reply, "NextToken")
            if not token:
                return found
