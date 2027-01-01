"""AWS IAM (Identity and Access Management): an account's roles, who may assume each, and
who may sign in through its OIDC providers.

Depends only on ``core`` and the shared AWS layer. It only reads. Public API::

    from libre_devops_helpers.aws import credentials_for, resolve
    from libre_devops_helpers.aws.iam import IamClient, web_identity_trusts

    profile = resolve(None, None, os.environ)
    with IamClient.for_profile(profile, credentials_for(profile.name, os.environ)) as iam:
        roles = iam.roles()
        for trust in web_identity_trusts(roles, iam.oidc_providers()):
            print(trust.issuer, trust.role, trust.subjects or "anyone it signs in")
"""

from libre_devops_helpers.aws.iam.client import (
    API_VERSION,
    IamClient,
    require_path,
    require_provider_arn,
)
from libre_devops_helpers.aws.iam.models import (
    Condition,
    OidcProvider,
    Principal,
    Role,
    Statement,
    read_policy,
)
from libre_devops_helpers.aws.iam.trust import (
    WEB_IDENTITY,
    WebIdentityTrust,
    unread,
    web_identity_trusts,
)

# The IAM actions its calls need.
REQUIREMENTS: tuple[str, ...] = (
    "iam:ListRoles",
    "iam:ListOpenIDConnectProviders",
    "iam:GetOpenIDConnectProvider",
)

__all__ = [
    "API_VERSION",
    "REQUIREMENTS",
    "WEB_IDENTITY",
    "Condition",
    "IamClient",
    "OidcProvider",
    "Principal",
    "Role",
    "Statement",
    "WebIdentityTrust",
    "read_policy",
    "require_path",
    "require_provider_arn",
    "unread",
    "web_identity_trusts",
]
