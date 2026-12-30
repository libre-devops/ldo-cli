"""AWS Account Management: the regions an account may use.

Depends only on ``core`` and the shared AWS layer. Public API::

    from libre_devops_helpers.aws import credentials_for, resolve
    from libre_devops_helpers.aws.account import AccountClient

    profile = resolve(None, None, os.environ)
    with AccountClient.for_profile(profile, credentials_for(profile.name, os.environ)) as account:
        for region in account.regions():
            print(region.name, region.status)
"""

from libre_devops_helpers.aws.account.client import PAGE, AccountClient
from libre_devops_helpers.aws.account.models import USABLE, Region

# The IAM actions its calls need.
REQUIREMENTS: tuple[str, ...] = ("account:ListRegions",)

__all__ = ["PAGE", "REQUIREMENTS", "USABLE", "AccountClient", "Region"]
