"""Copilot agents: Microsoft 365 Copilot app packages and Security Copilot manifests.

Checks them offline against Microsoft's own schemas and documented rules (``validation``),
runs their KQL in the Kusto emulator (``kql_tests``), and lists and publishes app packages in
an organisation's catalog through Graph (``catalog``).

A composite of ``core``, the shared Microsoft layer and the detections feature, whose Kusto
emulator and table schemas the KQL tests use.
"""

from libre_devops_helpers.microsoft.copilot.permissions import REQUIREMENTS

__all__ = ["REQUIREMENTS"]
