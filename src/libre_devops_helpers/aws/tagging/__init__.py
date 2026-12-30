"""The AWS Resource Groups Tagging API: an account's resources in a region, with their tags.

It knows a resource once it has been tagged, and of the services that support it, so it
shows what was deployed with tags (as Terraform's default tags do) and not every resource
there is. Depends only on ``core`` and the shared AWS layer. Public API::

    from libre_devops_helpers.aws import credentials_for, resolve
    from libre_devops_helpers.aws.tagging import TaggingClient

    profile = resolve(None, None, os.environ)
    with TaggingClient.for_profile(profile, credentials_for(profile.name, os.environ)) as tagging:
        for resource in tagging.resources(tags={"environment": ["dev"]}):
            print(resource.service, resource.kind, resource.name)
"""

from libre_devops_helpers.aws.tagging.client import (
    PAGE,
    TaggingClient,
    require_resource_type,
    tag_filters,
)
from libre_devops_helpers.aws.tagging.models import TaggedResource

# The IAM actions its calls need.
REQUIREMENTS: tuple[str, ...] = ("tag:GetResources",)

__all__ = [
    "PAGE",
    "REQUIREMENTS",
    "TaggedResource",
    "TaggingClient",
    "require_resource_type",
    "tag_filters",
]
