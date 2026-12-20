"""What the app catalog commands need from a Graph token.

Listing the catalog takes any of the permissions below, an application's included.
Publishing an app, or a new version of one, is delegated only: Graph has no application
permission for it, so a profile that signs in as an app is refused before anything is
sent. ``AppCatalog.Submit`` only submits an app for review (``--review``); publishing it
outright needs ``AppCatalog.ReadWrite.All``, and a new version of an app also needs the
Teams Service Administrator role or higher. The Azure CLI's Graph token carries none of
them unless an admin has consented them for the Azure CLI's app; otherwise use an
interactive or device-code profile whose app has them.
"""

from libre_devops_helpers.microsoft.resources import Requirement

READ = (
    "AppCatalog.Submit",
    "AppCatalog.Read.All",
    "AppCatalog.ReadWrite.All",
    "Directory.Read.All",
    "Directory.ReadWrite.All",
)
PUBLISH = ("AppCatalog.Submit", "AppCatalog.ReadWrite.All", "Directory.ReadWrite.All")

REQUIREMENTS = (
    Requirement("copilot apps", "graph", (READ,)),
    Requirement("copilot apps publish", "graph", (PUBLISH,)),
)
