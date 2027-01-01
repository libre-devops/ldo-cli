"""IAM's roles and OIDC providers, and a role's trust policy as who it lets in."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import unquote

from libre_devops_helpers.core import fields

ALLOW = "Allow"
# A principal that is anyone at all, which a policy writes as a bare star.
ANYONE = "*"
# The path of the roles a service makes for itself, which nobody else can change.
SERVICE_LINKED = "/aws-service-role/"
# The keys of a statement written as everything but what it names.
_NEGATED = ("NotPrincipal", "NotAction")


@dataclass(frozen=True)
class Principal:
    """One of those a statement is about: its ``kind`` as the policy names it (``AWS`` for an
    account, user or role, ``Service``, ``Federated`` for an identity provider, or ``*`` for
    anyone) and its ``value`` (an ARN, a service's name, or ``*``)."""

    kind: str
    value: str


@dataclass(frozen=True)
class Condition:
    """One test a request has to pass: the ``operator`` (``StringLike``), the ``key`` it reads
    from the request, and the ``values`` it may have."""

    operator: str
    key: str
    values: tuple[str, ...]


@dataclass(frozen=True)
class Statement:
    """One statement of a trust policy: whether it allows or denies (``effect``), whom
    (``principals``), to do what (``actions``), and under which ``conditions``.

    ``negated`` is True for one written with ``NotPrincipal`` or ``NotAction``: everyone, or
    everything, but what it names, which its ``principals`` and ``actions`` then do not say.
    """

    effect: str
    principals: tuple[Principal, ...]
    actions: tuple[str, ...]
    conditions: tuple[Condition, ...]
    negated: bool = False

    @property
    def allows(self) -> bool:
        """True when it lets its principals in, as opposed to keeping them out."""
        return self.effect == ALLOW


@dataclass(frozen=True)
class Role:
    """An IAM role. ``trust`` is its trust policy, which says who may assume it, and is empty
    when AWS gave one that cannot be read. ``max_session`` is in seconds."""

    name: str
    path: str
    arn: str
    id: str
    description: str
    created: datetime | None
    max_session: int | None
    trust: tuple[Statement, ...]

    @property
    def service_linked(self) -> bool:
        """True for a role an AWS service made for itself."""
        return self.path.startswith(SERVICE_LINKED)

    @property
    def trusted(self) -> tuple[Principal, ...]:
        """Everyone its trust policy allows in, each once, in the policy's order."""
        found: dict[Principal, None] = {}
        for statement in self.trust:
            if statement.allows:
                found.update(dict.fromkeys(statement.principals))
        return tuple(found)

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> Role:
        """A role as ``ListRoles`` answers."""
        return cls(
            name=fields.text(data, "RoleName"),
            path=fields.text(data, "Path"),
            arn=fields.text(data, "Arn"),
            id=fields.text(data, "RoleId"),
            description=fields.text(data, "Description"),
            created=moment(data.get("CreateDate")),
            max_session=_whole(data.get("MaxSessionDuration")),
            trust=read_policy(data.get("AssumeRolePolicyDocument")),
        )


@dataclass(frozen=True)
class OidcProvider:
    """An OIDC identity provider the account trusts to sign identities in. ``url`` is the
    issuer's, ``client_ids`` the audiences a token may be for."""

    arn: str
    url: str
    client_ids: tuple[str, ...]
    thumbprints: tuple[str, ...]
    created: datetime | None
    tags: Mapping[str, str]

    @property
    def issuer(self) -> str:
        """The issuer as a trust policy's condition keys name it: its URL without the
        scheme (``token.actions.githubusercontent.com``)."""
        return self.url.partition("://")[2] or self.url

    @classmethod
    def from_json(cls, arn: str, data: Mapping[str, Any]) -> OidcProvider:
        """A provider as ``GetOpenIDConnectProvider`` answers for ``arn``."""
        tags = {}
        for tag in fields.items(data.get("Tags")):
            found = fields.mapping(tag)
            tags[fields.text(found, "Key")] = fields.text(found, "Value")
        return cls(
            arn=arn,
            url=fields.text(data, "Url"),
            client_ids=_texts(data.get("ClientIDList")),
            thumbprints=_texts(data.get("ThumbprintList")),
            created=moment(data.get("CreateDate")),
            tags=tags,
        )


def moment(value: object) -> datetime | None:
    """A time as IAM gives one: seconds since 1970 when it answers in JSON, or text."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int | float):
        return datetime.fromtimestamp(value, UTC)
    return fields.when({"at": value}, "at")


def read_policy(document: object) -> tuple[Statement, ...]:
    """The statements of a policy ``document``, which IAM gives as JSON that is
    percent-encoded, or as the JSON itself: none when it cannot be read."""
    if isinstance(document, str):
        document = _decoded(document)
    listed = fields.mapping(document).get("Statement")
    # A policy with one statement may give it bare.
    statements = listed if isinstance(listed, list) else [listed]
    found = [_statement(item) for item in statements if isinstance(item, Mapping)]
    return tuple(found)


def _decoded(document: str) -> object:
    """A policy from its text: the JSON itself, or the JSON percent-encoded, as IAM sends it.
    The plain reading is tried first, as a policy's own text may hold a percent sign."""
    for text in (document, unquote(document)):
        try:
            return json.loads(text)
        except ValueError:
            continue
    return None


def _whole(value: object) -> int | None:
    number = fields.number(value)
    return None if number is None else int(number)


def _statement(data: Mapping[str, Any]) -> Statement:
    return Statement(
        effect=fields.text(data, "Effect"),
        principals=_principals(data.get("Principal")),
        actions=_texts(data.get("Action")),
        conditions=_conditions(data.get("Condition")),
        negated=any(key in data for key in _NEGATED),
    )


def _principals(given: object) -> tuple[Principal, ...]:
    if isinstance(given, str):
        # Only a star may stand alone: anyone at all.
        return (Principal(ANYONE, given),)
    found = []
    for kind, values in fields.mapping(given).items():
        found += [Principal(str(kind), value) for value in _texts(values)]
    return tuple(found)


def _conditions(given: object) -> tuple[Condition, ...]:
    found = []
    for operator, tests in fields.mapping(given).items():
        for key, values in fields.mapping(tests).items():
            found.append(Condition(str(operator), str(key), _texts(values)))
    return tuple(found)


def _texts(given: object) -> tuple[str, ...]:
    """One value or a list of them, as texts: a policy writes a single one bare."""
    if given is None:
        return ()
    listed = given if isinstance(given, list) else [given]
    return tuple(str(item) for item in listed)
