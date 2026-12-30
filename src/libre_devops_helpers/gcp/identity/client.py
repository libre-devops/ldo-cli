"""Google's token information endpoint: what a token is, asked of Google itself."""

from __future__ import annotations

from libre_devops_helpers.gcp.clients import GcpServiceClient
from libre_devops_helpers.gcp.identity.models import Caller


class IdentityClient(GcpServiceClient):
    """Asks Google about the access token it sends."""

    BASE_URL = "https://oauth2.googleapis.com"
    API_NAME = "Google sign-in"

    def caller(self) -> Caller:
        """Who the token is for. Every token may ask this of itself: no role is needed for
        it. The token goes in a header, as with every call, and never in the address."""
        return Caller.from_json(self.api.get("/tokeninfo"))
