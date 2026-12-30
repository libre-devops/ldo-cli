"""Who an access token is for, as Google describes the token."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from libre_devops_helpers.core import fields

USER = "user"
SERVICE_ACCOUNT = "service-account"
_SERVICE_ACCOUNT_DOMAIN = ".gserviceaccount.com"


@dataclass(frozen=True)
class Caller:
    """The account behind a token. ``email`` is empty when the token does not carry one,
    as a service account's does not unless it was asked for; ``subject`` is the account's
    own id, which it always carries."""

    email: str
    subject: str
    scopes: tuple[str, ...]
    expires_in: int | None

    @property
    def kind(self) -> str:
        """``user``, ``service-account``, or the empty string when the token does not say."""
        if not self.email:
            return ""
        return SERVICE_ACCOUNT if self.email.endswith(_SERVICE_ACCOUNT_DOMAIN) else USER

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> Caller:
        """A caller as the token information endpoint describes its token."""
        left = fields.number(data.get("expires_in"))
        return cls(
            email=fields.text(data, "email"),
            subject=fields.text(data, "sub") or fields.text(data, "azp"),
            scopes=tuple(fields.text(data, "scope").split()),
            expires_in=int(left) if left is not None else None,
        )
