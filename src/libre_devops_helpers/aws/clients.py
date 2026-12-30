"""The client base every AWS feature reads through: one service's API in one region.

A feature's client subclasses ``AwsServiceClient`` and names its service, and so is built
the same way as every other: ``create`` for a region, ``for_profile`` for a profile's
region, each signing its requests for that service (``aws.signing``).

AWS's APIs speak several protocols. The older ones (STS, IAM) take a form and are asked
here to answer in JSON, which they do when the request's Accept header asks for it; ``query``
is for them. A service that answers only in XML (EC2) needs a reader that is not here yet.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, ClassVar, Self
from urllib.parse import quote, urlencode

import requests

from libre_devops_helpers.aws.credentials import CredentialSource
from libre_devops_helpers.aws.process import SIGN_IN_HINT
from libre_devops_helpers.aws.profiles import Profile
from libre_devops_helpers.aws.regions import endpoint, require_region
from libre_devops_helpers.aws.signing import Signer
from libre_devops_helpers.core import fields
from libre_devops_helpers.core.http import ApiClient, ServiceClient

_FORM = "application/x-www-form-urlencoded; charset=utf-8"
_NOT_ALLOWED = (
    "the signed-in identity's policies do not allow this call: an IAM policy, a permissions "
    "boundary or an organisation's service control policy stands in the way"
)
_CLOCK = (
    "AWS refuses a request signed more than five minutes from its own time: check this "
    "machine's clock"
)
_BAD_KEY = (
    "AWS does not know the access key the request was signed with: it was deleted, or it "
    "belongs to another partition (China, GovCloud) than the region called"
)
# AWS error codes that say more than the HTTP status does. A 403 is as often a sign-in that
# has run out, or a clock that is wrong, as a missing permission.
ERROR_HINTS = {
    "ExpiredToken": SIGN_IN_HINT,
    "ExpiredTokenException": SIGN_IN_HINT,
    "RequestExpired": _CLOCK,
    "SignatureDoesNotMatch": _CLOCK,
    "InvalidSignatureException": _CLOCK,
    "InvalidClientTokenId": _BAD_KEY,
    "UnrecognizedClientException": _BAD_KEY,
    "AccessDenied": _NOT_ALLOWED,
    "AccessDeniedException": _NOT_ALLOWED,
    "UnauthorizedOperation": _NOT_ALLOWED,
    "OptInRequired": "the account has not turned this service or region on",
}


class AwsServiceClient(ServiceClient):
    """A client for one AWS service's API, in one region.

    ``SERVICE`` is the service's name in its endpoint (``sts``), which is also the name its
    requests are signed for unless ``SIGNING_NAME`` gives another. ``API_NAME`` is how
    errors name the API.
    """

    SERVICE: ClassVar[str]
    SIGNING_NAME: ClassVar[str | None] = None
    API_NAME: ClassVar[str] = "AWS"

    @classmethod
    def create(
        cls,
        credentials: CredentialSource,
        region: str,
        *,
        verify: bool | str = True,
        session: requests.Session | None = None,
    ) -> Self:
        """A client for ``region`` that signs with what ``credentials`` gives."""
        checked = require_region(region)
        api = ApiClient(
            endpoint(cls.SERVICE, checked),
            None,
            name=cls.API_NAME,
            verify=verify,
            session=session,
            signer=Signer(credentials, cls.SIGNING_NAME or cls.SERVICE, checked),
            error_hints=ERROR_HINTS,
        )
        return cls(api)

    @classmethod
    def for_profile(
        cls,
        profile: Profile,
        credentials: CredentialSource,
        *,
        verify: bool | str = True,
        session: requests.Session | None = None,
    ) -> Self:
        """A client for ``profile``'s region."""
        return cls.create(credentials, profile.region, verify=verify, session=session)

    def query(
        self, action: str, version: str, params: Mapping[str, str] | None = None
    ) -> Mapping[str, Any]:
        """Call ``action`` of an API that takes a form (STS, IAM), and return its result:
        what the reply holds under ``<action>Response`` and then ``<action>Result``."""
        form = {"Action": action, "Version": version, **(params or {})}
        reply = self.api.request(
            "POST",
            "/",
            headers={"Content-Type": _FORM},
            content=urlencode(form, quote_via=quote).encode("utf-8"),
        )
        return fields.mapping(fields.mapping(reply.get(f"{action}Response")).get(f"{action}Result"))
