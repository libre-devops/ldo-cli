"""AWS STS (the Security Token Service): the account and identity behind a sign-in.

Depends only on ``core`` and the shared AWS layer. Public API::

    from libre_devops_helpers.aws import credentials_for, resolve
    from libre_devops_helpers.aws.sts import StsClient

    profile = resolve(None, None, os.environ)
    with StsClient.for_profile(profile, credentials_for(profile.name, os.environ)) as sts:
        identity = sts.caller_identity()
        print(identity.account_id, identity.arn)
"""

from libre_devops_helpers.aws.sts.client import API_VERSION, StsClient
from libre_devops_helpers.aws.sts.models import ROOT, CallerIdentity

# The IAM actions its calls need: none. GetCallerIdentity is open to every identity.
REQUIREMENTS: tuple[str, ...] = ()

__all__ = ["API_VERSION", "REQUIREMENTS", "ROOT", "CallerIdentity", "StsClient"]
