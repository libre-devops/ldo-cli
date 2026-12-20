"""Security incidents (Security Incident Response): their fields and choices, the incidents
themselves, and raising one.

Public API::

    from libre_devops_helpers.servicenow.security_incidents import SecurityIncidentClient

    client = SecurityIncidentClient(tables)
    client.fields()                 # every field, with its type, reference and choices
    client.security_incidents()     # the open ones, newest first
"""

from libre_devops_helpers.servicenow.roles import RoleRequirement
from libre_devops_helpers.servicenow.security_incidents.changes import Asked, Plan, carry_out, read
from libre_devops_helpers.servicenow.security_incidents.client import (
    TABLE,
    SecurityIncidentClient,
    is_sys_id,
)
from libre_devops_helpers.servicenow.security_incidents.models import (
    Choice,
    Field,
    SecurityIncident,
)
from libre_devops_helpers.servicenow.security_incidents.values import choice, resolve

# Security Incident Response's own roles. Reading the field dictionary takes admin, or a
# role its access controls let read sys_dictionary, on a default instance.
REQUIREMENTS = (
    RoleRequirement(
        "read security incidents", ("sn_si.read", "sn_si.analyst", "sn_si.manager", "sn_si.admin")
    ),
    RoleRequirement("raise security incidents", ("sn_si.analyst", "sn_si.manager", "sn_si.admin")),
)

__all__ = [
    "REQUIREMENTS",
    "TABLE",
    "Asked",
    "Choice",
    "Field",
    "Plan",
    "SecurityIncident",
    "SecurityIncidentClient",
    "carry_out",
    "choice",
    "is_sys_id",
    "read",
    "resolve",
]
