"""The Security Token Service: who a set of credentials is."""

from __future__ import annotations

from libre_devops_helpers.aws.clients import AwsServiceClient
from libre_devops_helpers.aws.sts.models import CallerIdentity

API_VERSION = "2011-06-15"


class StsClient(AwsServiceClient):
    """Reads STS in one region."""

    SERVICE = "sts"
    API_NAME = "AWS STS"

    def caller_identity(self) -> CallerIdentity:
        """The account and identity the credentials belong to. Every identity may ask this:
        no policy is needed for it, and none can refuse it."""
        return CallerIdentity.from_json(self.query("GetCallerIdentity", API_VERSION))
