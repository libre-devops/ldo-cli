"""Google Cloud: sign-in, and the client base its features build on.

Laid out like the Microsoft and AWS packages: this shared layer (``process``, ``tokens``,
``profiles``, ``clients``) depends on ``core`` only, and each feature (``identity``,
``resourcemanager``) on this layer.

The sign-in is gcloud's own, and there is no key file anywhere. Nothing is kept by ldo: a
token is asked of gcloud, or read from the environment in a pipeline that got one through
workload identity federation, when a command needs it.

Public API::

    from libre_devops_helpers.gcp import resolve, token_for
    from libre_devops_helpers.gcp.resourcemanager import ResourceManagerClient

    profile = resolve(None, None, os.environ)  # a gcloud configuration, and its project
    with ResourceManagerClient.create(token_for(profile.name, os.environ)) as manager:
        print(manager.project(profile.project).number)
"""

from libre_devops_helpers.gcp.clients import ERROR_HINTS, GcpServiceClient
from libre_devops_helpers.gcp.process import (
    CA_BUNDLE_ENV,
    INSTALL_HINT,
    SIGN_IN_HINT,
    GcloudError,
    GcloudRunner,
)
from libre_devops_helpers.gcp.profiles import (
    PROJECT_ENV,
    Profile,
    project_from_env,
    require_configuration_name,
    require_project_id,
    resolve,
)
from libre_devops_helpers.gcp.tokens import (
    TOKEN_ENV,
    CachingToken,
    EnvironmentToken,
    GcloudToken,
    TokenSource,
    token_for,
)

__all__ = [
    "CA_BUNDLE_ENV",
    "ERROR_HINTS",
    "INSTALL_HINT",
    "PROJECT_ENV",
    "SIGN_IN_HINT",
    "TOKEN_ENV",
    "CachingToken",
    "EnvironmentToken",
    "GcloudError",
    "GcloudRunner",
    "GcloudToken",
    "GcpServiceClient",
    "Profile",
    "TokenSource",
    "project_from_env",
    "require_configuration_name",
    "require_project_id",
    "resolve",
    "token_for",
]
