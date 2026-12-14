"""Jira Cloud, through its REST API (v3): searching issues, reading one, projects, and
changing an issue as ``changes`` plans it."""

from __future__ import annotations

import re
from typing import Any

from libre_devops_helpers.atlassian import adf
from libre_devops_helpers.atlassian.client import AtlassianServiceClient
from libre_devops_helpers.atlassian.jira.changes import Plan
from libre_devops_helpers.atlassian.jira.models import Issue, Person, Project, Transition
from libre_devops_helpers.core import fields
from libre_devops_helpers.core.errors import ApiError, InputError
from libre_devops_helpers.core.markdown import html_to_markdown

# Jira refuses a query with no restriction at all, so none is ever sent without one.
DEFAULT_JQL = "statusCategory != Done ORDER BY updated DESC"
FIELDS = "summary,status,issuetype,priority,assignee,reporter,created,updated,labels,project"
_ISSUE_KEY = re.compile(r"[A-Za-z][A-Za-z0-9_]*-[1-9][0-9]*")
_PROJECT_KEY = re.compile(r"[A-Za-z][A-Za-z0-9_]*")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_PAGE = 100  # the most Jira gives in one page of a search, or of an issue's comments
_PEOPLE = 50  # the most people one search for an assignee gives
_ISSUE = "/rest/api/3/issue"
WRITE_HINT = (
    "changing an issue takes the project's own permission for it (Add Comments, Assign "
    "Issues, Transition Issues or Edit Issues): ask whoever administers the project"
)
# How each change is sent: the method, what follows the issue in the path, and whether
# sending it twice does it once. A comment sent twice is there twice, and a transition
# taken twice may move the issue on again, so neither is sent again on a timeout or a 5xx:
# a second run makes the change if it is not made by then.
_SENDS = {
    "assignee": ("PUT", "/assignee", True),
    "labels": ("PUT", "", True),
    "status": ("POST", "/transitions", False),
    "comment": ("POST", "/comment", False),
}


class JiraClient(AtlassianServiceClient):
    """Reads one site's Jira as one account, and changes an issue when given a plan to.
    Close it when done."""

    NAME = "Jira"

    @property
    def site(self) -> str:
        """The site's address, for links."""
        return self.api.base_url

    def whoami(self) -> dict[str, Any]:
        """The account the token belongs to, as Jira has it."""
        return self.api.get("/rest/api/3/myself")

    def issues(self, jql: str = DEFAULT_JQL, *, limit: int = 50) -> list[Issue]:
        """The issues ``jql`` finds, in its order, up to ``limit``."""
        if limit < 1:
            raise ValueError("limit must be at least 1")
        found: list[Issue] = []
        token = ""
        while len(found) < limit:
            params = {
                "jql": jql,
                "fields": FIELDS,
                "maxResults": str(min(_PAGE, limit - len(found))),
            }
            if token:
                params["nextPageToken"] = token
            page = self.api.get("/rest/api/3/search/jql", params=params)
            found += [Issue.from_api(item, self.site) for item in page.get("issues", [])]
            token = str(page.get("nextPageToken") or "")
            if page.get("isLast", True) or not token:
                break
        return found[:limit]

    def me(self) -> Person:
        """Whoever the token is for: who "me" is, for giving them an issue."""
        return Person.from_api(self.whoami())

    def issue(self, key: str, *, description: bool = True) -> Issue:
        """One issue, with its description as Markdown unless ``description`` is False."""
        path = f"{_ISSUE}/{_key(key)}"
        if not description:
            return Issue.from_api(self.api.get(path, params={"fields": FIELDS}), self.site)
        data = self.api.get(
            path, params={"fields": f"{FIELDS},description", "expand": "renderedFields"}
        )
        rendered = data.get("renderedFields") or {}
        html = rendered.get("description") if isinstance(rendered, dict) else None
        described = html_to_markdown(html) if isinstance(html, str) and html else ""
        return Issue.from_api(data, self.site, described.strip())

    def projects(self) -> list[Project]:
        """Every project the account can see."""
        found: list[Project] = []
        start = 0
        while True:
            page = self.api.get(
                "/rest/api/3/project/search", params={"startAt": str(start), "maxResults": "50"}
            )
            values = page.get("values", [])
            found += [Project.from_api(item, self.site) for item in values]
            start += len(values)
            if page.get("isLast", True) or not values:
                return found

    def comments(self, key: str) -> list[str]:
        """The text of every comment on an issue, oldest first, each as plain lines
        (``adf.to_text``)."""
        path = f"{_ISSUE}/{_key(key)}/comment"
        found: list[str] = []
        while True:
            page = self.api.get(path, params={"startAt": str(len(found)), "maxResults": str(_PAGE)})
            comments = fields.items(page.get("comments"))
            found += [adf.to_text(fields.mapping(comment).get("body")) for comment in comments]
            total = fields.number(page.get("total"))
            if not comments or total is None or len(found) >= total:
                return found

    def transitions(self, key: str) -> list[Transition]:
        """The moves an issue can make from where it stands, as this account, each with the
        fields its screen will not go without."""
        page = self.api.get(
            f"{_ISSUE}/{_key(key)}/transitions", params={"expand": "transitions.fields"}
        )
        found = [fields.mapping(item) for item in fields.items(page.get("transitions"))]
        return [Transition.from_api(item) for item in found if item.get("isAvailable") is not False]

    def assignable(self, project: str, query: str) -> list[Person]:
        """The people ``query`` finds who can be given ``project``'s issues: those whose
        name or email starts with it. An email hidden by its owner's privacy settings may
        not be found by."""
        if not _PROJECT_KEY.fullmatch(project):
            raise InputError(f"{project!r} is not a project key")
        if not query.strip() or _CONTROL.search(query.strip()):
            raise InputError("a person is found by one line of text: a name or an email")
        found = self.api.get_list(
            "/rest/api/3/user/assignable/search",
            params={"project": project, "query": query.strip(), "maxResults": str(_PEOPLE)},
        )
        return [Person.from_api(fields.mapping(item)) for item in found]

    def change(self, planned: Plan) -> None:
        """Make the changes ``planned`` holds (see ``changes.plan``), a request for each, in
        its order. Nothing is sent for a plan with no changes."""
        path = f"{_ISSUE}/{_key(planned.issue.key)}"
        try:
            for step in planned.steps:
                method, rest, again = _SENDS[step.field]
                self.api.request(
                    method,
                    path + rest,
                    json_body=dict(step.body),
                    allow_empty=True,
                    idempotent=again,
                )
        except ApiError as exc:
            raise _explained(exc) from None


def _key(key: str) -> str:
    """An issue's key, once it is one: it goes into the path."""
    wanted = key.strip().upper()
    if not _ISSUE_KEY.fullmatch(wanted):
        raise InputError(f"{key!r} is not an issue key", hint="e.g. OPS-123")
    return wanted


def _explained(exc: ApiError) -> ApiError:
    """A change that was refused, saying what changing an issue takes."""
    if exc.status == 403:
        return ApiError(
            str(exc), status=exc.status, code=exc.code, request_id=exc.request_id, hint=WRITE_HINT
        )
    return exc
