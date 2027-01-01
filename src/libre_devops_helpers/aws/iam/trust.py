"""Who an account's OIDC providers let in: each role that trusts one, and whom it takes.

A role is assumed through an OIDC provider when a statement of its trust policy allows
``sts:AssumeRoleWithWebIdentity`` to the provider, as a ``Federated`` principal. What keeps
it to the identities meant is the statement's conditions on the token's claims, which AWS
names after the issuer: ``token.actions.githubusercontent.com:sub`` is the subject, which for
GitHub says the repository and the branch or environment. A statement with no such condition
takes every identity the provider signs in, which for a public provider is anyone's.

Only what allows is read. A statement that denies can take some of it back, and one written
with ``NotPrincipal`` or ``NotAction`` says what it leaves out: neither is weighed here.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from libre_devops_helpers.aws import arns
from libre_devops_helpers.aws.iam.client import OIDC_PROVIDER
from libre_devops_helpers.aws.iam.models import Condition, OidcProvider, Role, Statement
from libre_devops_helpers.core.errors import InputError

WEB_IDENTITY = "sts:AssumeRoleWithWebIdentity"
FEDERATED = "Federated"
# The operators that name what a claim may be. A set operator may stand before one, and
# IfExists after it: the claims of a token are always there, so neither changes the answer.
_NAMING = frozenset({"stringequals", "stringlike", "stringequalsignorecase"})
# The one of them that reads a star as anything: to the others it is a star and no more.
_LIKE = "stringlike"
_SET = re.compile(r"for(anyvalue|allvalues):")


@dataclass(frozen=True)
class WebIdentityTrust:
    """One way in through an OIDC provider: a statement of ``role``'s trust policy that lets
    the identities the provider signs in assume it.

    ``issuer`` is the provider's, as its ARN and so its condition keys name it. ``known`` is
    False when the account has no such provider, so nothing can come in this way until it
    has. ``role`` is empty for a provider no role trusts. ``subjects`` and ``audiences`` are
    what the statement says the token's ``sub`` and ``aud`` may be, and ``conditions`` is all
    it asks, as written. ``open`` is True when the role takes any identity the provider signs
    in: the statement names no subject, or takes one like a lone star. It is about the trust
    policy alone, whether or not the account has the provider.
    """

    provider_arn: str
    issuer: str
    known: bool
    role: str = ""
    role_arn: str = ""
    subjects: tuple[str, ...] = ()
    audiences: tuple[str, ...] = ()
    conditions: tuple[Condition, ...] = ()
    open: bool = False

    @property
    def state(self) -> str:
        """``unused`` for a provider no role trusts, ``missing`` for a role that trusts a
        provider the account has not got, ``open`` for a role that takes anyone the
        provider signs in, else ``limited``."""
        if not self.role:
            return "unused"
        if not self.known:
            return "missing"
        return "open" if self.open else "limited"


def web_identity_trusts(
    roles: Iterable[Role], providers: Sequence[OidcProvider]
) -> list[WebIdentityTrust]:
    """Every way in through an OIDC provider: the account's ``providers`` in their order,
    each with the roles that trust it, or by itself when none does, and then the roles that
    trust a provider the account has not got."""
    known = {provider.arn: provider for provider in providers}
    found: dict[str, list[WebIdentityTrust]] = {arn: [] for arn in known}
    for role in roles:
        for statement in role.trust:
            for arn in _providers_of(statement):
                found.setdefault(arn, []).append(_way_in(role, statement, arn, arn in known))
    listed: list[WebIdentityTrust] = []
    for arn, trusts in found.items():
        unused = WebIdentityTrust(arn, _issuer(arn) or known[arn].issuer, known=True)
        listed += trusts or [unused]
    return listed


def _way_in(role: Role, statement: Statement, arn: str, known: bool) -> WebIdentityTrust:
    """The way in that ``statement`` of ``role``'s trust policy gives the provider ``arn``."""
    # A condition key is the issuer as the ARN has it, so that is what the claims are read by.
    issuer = _issuer(arn)
    subjects = _claim(statement, issuer, "sub")
    return WebIdentityTrust(
        provider_arn=arn,
        issuer=issuer,
        known=known,
        role=role.name,
        role_arn=role.arn,
        subjects=subjects,
        audiences=_claim(statement, issuer, "aud"),
        conditions=statement.conditions,
        open=not subjects or _takes_any(statement, issuer),
    )


def unread(role: Role) -> bool:
    """True when ``role``'s trust policy has a statement that allows by leaving out
    (``NotPrincipal`` or ``NotAction``), which says more than is read here."""
    return any(statement.allows and statement.negated for statement in role.trust)


def _providers_of(statement: Statement) -> list[str]:
    """The ARNs of the OIDC providers ``statement`` lets assume the role, each once."""
    if not statement.allows or not any(_covers(action) for action in statement.actions):
        return []
    found: dict[str, None] = {}
    for principal in statement.principals:
        if principal.kind == FEDERATED and _issuer(principal.value):
            found[principal.value] = None
    return list(found)


def _covers(action: str) -> bool:
    """True when ``action``, as a policy writes one, takes in assuming a role with a web
    identity: its name in any case, or a pattern of stars and question marks that fits it."""
    pattern = re.escape(action.strip()).replace(r"\*", ".*").replace(r"\?", ".")
    return re.fullmatch(pattern, WEB_IDENTITY, flags=re.IGNORECASE) is not None


def _issuer(arn: str) -> str:
    """The issuer an OIDC provider's ARN names, or the empty string for anything else (a
    SAML provider, or one of the providers AWS has built in, which have no ARN)."""
    try:
        parsed = arns.parse(arn)
    except InputError:
        return ""
    if parsed.service != "iam" or parsed.kind != OIDC_PROVIDER:
        return ""
    return parsed.name


def _claim(statement: Statement, issuer: str, claim: str) -> tuple[str, ...]:
    """What ``statement`` says the token's ``claim`` may be, each value once. A condition
    key's name is read in any case, as AWS reads it."""
    key = f"{issuer}:{claim}".lower()
    found: dict[str, None] = {}
    for condition in statement.conditions:
        if condition.key.lower() == key and _names(condition.operator):
            found.update(dict.fromkeys(condition.values))
    return tuple(found)


def _takes_any(statement: Statement, issuer: str) -> bool:
    """True when ``statement`` takes a subject like a lone star, which is every subject."""
    key = f"{issuer}:sub".lower()
    for condition in statement.conditions:
        if condition.key.lower() != key or _plain(condition.operator) != _LIKE:
            continue
        if any(value and not value.strip("*") for value in condition.values):
            return True
    return False


def _names(operator: str) -> bool:
    """True for an operator that says what a value may be, as opposed to what it may not."""
    return _plain(operator) in _NAMING


def _plain(operator: str) -> str:
    """An operator in lower case, without a set operator before it or IfExists after it."""
    return _SET.sub("", operator.strip().lower()).removesuffix("ifexists")
