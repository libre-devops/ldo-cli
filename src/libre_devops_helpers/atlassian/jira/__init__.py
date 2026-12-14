"""Jira Cloud: search issues with JQL, read one (its description as Markdown), list
projects, and change an issue (who has it, where it stands, its labels, a comment), as the
account whose API token the profile names.

Depends only on ``core`` and the shared Atlassian layer. Public API::

    from libre_devops_helpers.atlassian.jira import JiraClient

    with JiraClient.for_profile(profile, os.environ) as jira:
        for issue in jira.issues("project = OPS AND statusCategory != Done", limit=20):
            print(issue.key, issue.status, issue.summary)
        print(jira.issue("OPS-12").description)

        # What a comment would change, then the change itself: nothing is sent before then.
        plans = changes.read(jira, ["OPS-12"], changes.Asked(comment="Patched tonight"))
        outcomes, stopped = changes.carry_out(jira, plans, write=True)
"""

from libre_devops_helpers.atlassian.jira import changes
from libre_devops_helpers.atlassian.jira.client import DEFAULT_JQL, FIELDS, WRITE_HINT, JiraClient
from libre_devops_helpers.atlassian.jira.models import Issue, Person, Project, Transition

# Nothing past the token: it reads, and changes, what its account may in Jira's own
# permissions.
REQUIREMENTS: tuple[str, ...] = ()

__all__ = [
    "DEFAULT_JQL",
    "FIELDS",
    "REQUIREMENTS",
    "WRITE_HINT",
    "Issue",
    "JiraClient",
    "Person",
    "Project",
    "Transition",
    "changes",
]
