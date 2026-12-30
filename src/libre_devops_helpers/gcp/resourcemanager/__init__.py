"""Cloud Resource Manager: the projects an account can see.

Depends only on ``core`` and the shared Google Cloud layer. Public API::

    from libre_devops_helpers.gcp import token_for
    from libre_devops_helpers.gcp.resourcemanager import ResourceManagerClient

    with ResourceManagerClient.create(token_for(None, os.environ)) as manager:
        for project in manager.projects():
            print(project.id, project.number, project.parent)
"""

from libre_devops_helpers.gcp.resourcemanager.client import PAGE, ResourceManagerClient
from libre_devops_helpers.gcp.resourcemanager.models import ACTIVE, Project

# The permissions its calls need, each on the project read.
REQUIREMENTS: tuple[str, ...] = ("resourcemanager.projects.get",)

__all__ = ["ACTIVE", "PAGE", "REQUIREMENTS", "Project", "ResourceManagerClient"]
