"""Google's sign-in: who an access token is for.

Depends only on ``core`` and the shared Google Cloud layer. Public API::

    from libre_devops_helpers.gcp import token_for
    from libre_devops_helpers.gcp.identity import IdentityClient

    with IdentityClient.create(token_for(None, os.environ)) as identity:
        print(identity.caller().email)
"""

from libre_devops_helpers.gcp.identity.client import IdentityClient
from libre_devops_helpers.gcp.identity.models import SERVICE_ACCOUNT, USER, Caller

# The permissions its calls need: none. Every token may be asked about itself.
REQUIREMENTS: tuple[str, ...] = ()

__all__ = ["REQUIREMENTS", "SERVICE_ACCOUNT", "USER", "Caller", "IdentityClient"]
