"""What each PIM feature needs from a Graph token, as Graph itself reports it.

Graph asks for a ReadWrite scope even to list requests, and that scope is the one a
request to activate or deactivate a role is made with, so activating needs nothing that
reading does not. PIM for Azure resources goes through ARM and rests on Azure RBAC
instead, so it has no requirements here.
"""

from libre_devops_helpers.microsoft.resources import Requirement

_ROLE_MANAGEMENT = (
    "RoleManagement.Read.Directory",
    "RoleManagement.Read.All",
    "RoleManagement.ReadWrite.Directory",
)

# Graph gives a role's id alone, so every Entra command reads the roles' names as well.
_ROLE_NAMES = (
    "RoleManagement.Read.Directory",
    "Directory.Read.All",
    "RoleManagement.ReadWrite.Directory",
    "Directory.ReadWrite.All",
)

REQUIREMENTS = (
    Requirement(
        "pim entra eligible",
        "graph",
        (
            (
                "RoleEligibilitySchedule.Read.Directory",
                "RoleEligibilitySchedule.ReadWrite.Directory",
                *_ROLE_MANAGEMENT,
            ),
            _ROLE_NAMES,
        ),
    ),
    Requirement(
        "pim entra active",
        "graph",
        (
            (
                "RoleAssignmentSchedule.Read.Directory",
                "RoleAssignmentSchedule.ReadWrite.Directory",
                *_ROLE_MANAGEMENT,
            ),
            _ROLE_NAMES,
        ),
    ),
    Requirement(
        "pim entra requests",
        "graph",
        (
            ("RoleAssignmentSchedule.ReadWrite.Directory", "RoleManagement.ReadWrite.Directory"),
            _ROLE_NAMES,
        ),
    ),
    Requirement(
        "pim entra settings",
        "graph",
        (
            (
                "RoleManagementPolicy.Read.Directory",
                "RoleManagementPolicy.ReadWrite.Directory",
                *_ROLE_MANAGEMENT,
            ),
            _ROLE_NAMES,
        ),
    ),
    Requirement(
        "pim groups eligible",
        "graph",
        (
            (
                "PrivilegedEligibilitySchedule.Read.AzureADGroup",
                "PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup",
                "PrivilegedAccess.Read.AzureADGroup",
                "PrivilegedAccess.ReadWrite.AzureADGroup",
            ),
        ),
    ),
    Requirement(
        "pim groups active",
        "graph",
        (
            (
                "PrivilegedAssignmentSchedule.Read.AzureADGroup",
                "PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup",
                "PrivilegedAccess.Read.AzureADGroup",
                "PrivilegedAccess.ReadWrite.AzureADGroup",
            ),
        ),
    ),
    Requirement(
        "pim groups requests",
        "graph",
        (
            (
                "PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup",
                "PrivilegedAccess.ReadWrite.AzureADGroup",
            ),
        ),
    ),
    Requirement(
        "pim groups settings",
        "graph",
        (
            (
                "RoleManagementPolicy.Read.AzureADGroup",
                "RoleManagementPolicy.ReadWrite.AzureADGroup",
            ),
        ),
    ),
    # Without one of these a group shows as its id, and cannot be given by name.
    Requirement(
        "pim groups names",
        "graph",
        (
            (
                "Group.ReadBasic.All",
                "GroupMember.Read.All",
                "Group.Read.All",
                "Group.ReadWrite.All",
                "Directory.Read.All",
                "Directory.ReadWrite.All",
            ),
        ),
    ),
)
