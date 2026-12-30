"""What STS says about whoever signed a request."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from libre_devops_helpers.aws import arns
from libre_devops_helpers.core import fields
from libre_devops_helpers.core.errors import InputError

ROOT = "root"
# An identity's kind (the first part of its ARN's resource) when it is a session: its name
# is then the role or user it is a session of, and what follows is the session's own name.
_SESSIONS = frozenset({"assumed-role", "federated-user"})


@dataclass(frozen=True)
class CallerIdentity:
    """The account and identity that a set of credentials belongs to.

    ``kind`` is ``root``, ``user``, ``assumed-role`` or ``federated-user``; ``name`` the
    user, or the role a session is of (without its path); ``session`` the session's own
    name, which for a sign-in through IAM Identity Center is the person's.
    """

    account_id: str
    arn: str
    user_id: str
    partition: str
    kind: str
    name: str
    session: str

    @property
    def root(self) -> bool:
        """True for the account's root user, which no policy can limit."""
        return self.kind == ROOT

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> CallerIdentity:
        """An identity as ``GetCallerIdentity`` answers."""
        text = fields.text(data, "Arn")
        try:
            arn = arns.parse(text)
        except InputError:
            return cls(
                fields.text(data, "Account"), text, fields.text(data, "UserId"), "", "", "", ""
            )
        name, _, session = arn.name.partition("/")
        if arn.kind not in _SESSIONS:
            # A user's ARN carries its path: the name is the last part of it.
            name, session = arn.name.rpartition("/")[2], ""
        return cls(
            account_id=fields.text(data, "Account") or arn.account,
            arn=text,
            user_id=fields.text(data, "UserId"),
            partition=arn.partition,
            kind=arn.kind,
            name=name,
            session=session,
        )
