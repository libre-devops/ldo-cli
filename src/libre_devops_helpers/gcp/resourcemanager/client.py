"""Cloud Resource Manager: projects, and where each sits."""

from __future__ import annotations

from libre_devops_helpers.gcp.clients import GcpServiceClient
from libre_devops_helpers.gcp.profiles import require_project_id
from libre_devops_helpers.gcp.resourcemanager.models import Project

# How many projects are asked for in one reply.
PAGE = 100


class ResourceManagerClient(GcpServiceClient):
    """Reads Cloud Resource Manager."""

    BASE_URL = "https://cloudresourcemanager.googleapis.com"
    API_NAME = "Google Cloud Resource Manager"

    def project(self, project: str) -> Project:
        """The project with this id or number. Google answers one the account may not
        read and one that does not exist the same way: as refused."""
        return Project.from_json(self.api.get(f"/v3/projects/{require_project_id(project)}"))

    def projects(self) -> list[Project]:
        """Every project the account may read, whichever organisation or folder it is in,
        those waiting to be deleted among them."""
        listed = self.listed("/v3/projects:search", "projects", {"pageSize": str(PAGE)})
        return [Project.from_json(item) for item in listed]
