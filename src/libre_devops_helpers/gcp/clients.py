"""The client base every Google Cloud feature reads through: one of Google's APIs.

A feature's client subclasses ``GcpServiceClient`` and names its API's address, and so is
built the same way as every other: ``create`` with where its token comes from.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, ClassVar, Self

import requests

from libre_devops_helpers.core import fields
from libre_devops_helpers.core.http import ApiClient, ServiceClient
from libre_devops_helpers.gcp.process import SIGN_IN_HINT
from libre_devops_helpers.gcp.tokens import TokenSource

_NOT_ALLOWED = (
    "the signed-in account may not read this, or it is not there: Google answers both the "
    "same way. Check the name, and the account's roles on it"
)
# Google's error statuses that say more than the HTTP status does.
ERROR_HINTS = {
    "UNAUTHENTICATED": SIGN_IN_HINT,
    "invalid_token": SIGN_IN_HINT,
    "PERMISSION_DENIED": _NOT_ALLOWED,
}


class GcpServiceClient(ServiceClient):
    """A client for one of Google's APIs. ``BASE_URL`` is where the API is, and
    ``API_NAME`` how errors name it."""

    BASE_URL: ClassVar[str]
    API_NAME: ClassVar[str] = "Google Cloud"

    @classmethod
    def create(
        cls,
        token: TokenSource,
        *,
        verify: bool | str = True,
        session: requests.Session | None = None,
    ) -> Self:
        """A client that sends the access token ``token`` gives with each request."""
        api = ApiClient(
            cls.BASE_URL,
            token,
            name=cls.API_NAME,
            verify=verify,
            session=session,
            error_hints=ERROR_HINTS,
        )
        return cls(api)

    def listed(
        self, path: str, key: str, params: Mapping[str, str] | None = None
    ) -> list[Mapping[str, Any]]:
        """Every item under ``key`` of a list that Google gives in pages, each page naming
        the next with ``nextPageToken``."""
        found: list[Mapping[str, Any]] = []
        asked = dict(params or {})
        while True:
            reply = self.api.get(path, params=asked)
            found += [fields.mapping(item) for item in fields.items(reply.get(key))]
            token = fields.text(reply, "nextPageToken")
            if not token:
                return found
            asked["pageToken"] = token
