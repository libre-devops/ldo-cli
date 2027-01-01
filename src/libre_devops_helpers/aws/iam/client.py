"""IAM: the roles of an account, and the identity providers it trusts."""

from __future__ import annotations

import re
from typing import Self

import requests

from libre_devops_helpers.aws import arns
from libre_devops_helpers.aws.clients import AwsServiceClient
from libre_devops_helpers.aws.credentials import CredentialSource
from libre_devops_helpers.aws.iam.models import OidcProvider, Role
from libre_devops_helpers.aws.regions import partition, require_region
from libre_devops_helpers.core import fields
from libre_devops_helpers.core.errors import ApiError, InputError, NotFoundError

API_VERSION = "2010-05-08"
# The most roles AWS gives in one reply.
PAGE = 1000
OIDC_PROVIDER = "oidc-provider"
# IAM has one address for a whole partition, which is not where the other services' are: in
# the standard partition it names no region. (its address, the region requests are signed for).
_PLACES = {
    "aws": ("https://iam.amazonaws.com", "us-east-1"),
    "aws-cn": ("https://iam.cn-north-1.amazonaws.com.cn", "cn-north-1"),
    "aws-us-gov": ("https://iam.us-gov.amazonaws.com", "us-gov-west-1"),
}
# The code IAM refuses with when what was named is not there.
_NO_SUCH = "NoSuchEntity"
_PATH = re.compile(r"/[\x21-\x7e]{0,511}")


class IamClient(AwsServiceClient):
    """Reads IAM, which has one address for a whole partition."""

    SERVICE = "iam"
    API_NAME = "AWS IAM"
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
        """A client for the partition ``region`` is in."""
        address, signed_for = _PLACES[partition(require_region(region))]
        return cls.at(address, signed_for, credentials, verify=verify, session=session)

    def roles(self, path: str = "/") -> list[Role]:
        """The account's roles whose path starts with ``path``, each with its trust policy:
        every role, for the path all of them are under."""
        params = {"MaxItems": str(PAGE), "PathPrefix": require_path(path)}
        found: list[Role] = []
        while True:
            reply = self.query("ListRoles", API_VERSION, params)
            listed = fields.items(reply.get("Roles"))
            found += [Role.from_json(fields.mapping(item)) for item in listed]
            marker = fields.text(reply, "Marker")
            if not fields.flag(reply.get("IsTruncated")) or not marker:
                return found
            params["Marker"] = marker

    def oidc_providers(self) -> list[OidcProvider]:
        """The OIDC identity providers the account trusts. AWS lists only their ARNs, so
        each is then asked for by itself."""
        reply = self.query("ListOpenIDConnectProviders", API_VERSION)
        found: list[OidcProvider] = []
        for item in fields.items(reply.get("OpenIDConnectProviderList")):
            arn = fields.text(fields.mapping(item), "Arn")
            if arn:
                found.append(self.oidc_provider(arn))
        return found

    def oidc_provider(self, arn: str) -> OidcProvider:
        """The OIDC provider with this ARN, or a NotFoundError when the account has none."""
        checked = require_provider_arn(arn)
        params = {"OpenIDConnectProviderArn": checked}
        try:
            reply = self.query("GetOpenIDConnectProvider", API_VERSION, params)
        except ApiError as error:
            if error.code != _NO_SUCH:
                raise
            raise NotFoundError(
                f"the account has no OIDC provider {checked}",
                hint="list the ones it has, and check the account and the issuer in the ARN",
            ) from error
        return OidcProvider.from_json(checked, reply)


def require_path(value: str) -> str:
    """``value`` as the start of an IAM path (``/`` for every role, ``/deploy/`` for those
    under it), or an InputError saying what one looks like."""
    text = value.strip()
    if not _PATH.fullmatch(text):
        raise InputError(
            f"{value!r} is not an IAM path",
            hint="a path starts with a slash and has no spaces, such as /deploy/",
        )
    return text


def require_provider_arn(value: str) -> str:
    """``value`` as the ARN of an IAM OIDC provider, or an InputError saying what one is."""
    text = value.strip()
    arn = arns.parse(text)
    if arn.service != "iam" or arn.kind != OIDC_PROVIDER or not arn.name:
        raise InputError(
            f"{value!r} is not the ARN of an OIDC provider",
            hint="one reads arn:aws:iam::ACCOUNT:oidc-provider/ISSUER",
        )
    return text
