"""A fake Atlassian Cloud site: Jira's and Confluence's REST APIs, as the real one pages them,
refusing any request without the right email and API token. Its issues can be changed as
Jira's can: given to someone, moved along a workflow, labelled and commented on."""

import base64
from urllib.parse import parse_qs, unquote, urlsplit

from fakes.http import json_body

SITE = "https://contoso.atlassian.net"
EMAIL = "ana@example.com"
TOKEN = "atl-token"
ENV = {"JIRA_INSTANCE": SITE, "JIRA_EMAIL": EMAIL, "JIRA_TOKEN": TOKEN}
ANA = {"accountId": "acc1", "displayName": "Ana", "emailAddress": EMAIL, "active": True}
BEN = {
    "accountId": "acc2",
    "displayName": "Ben Brown",
    "emailAddress": "ben@example.com",
    "active": True,
}
# Bea's privacy settings hide her email, and Cal has left.
BEA = {"accountId": "acc3", "displayName": "Bea Black", "active": True}
CAL = {
    "accountId": "acc4",
    "displayName": "Cal",
    "emailAddress": "cal@example.com",
    "active": False,
}
# The moves each status allows: a transition's id, its name and where it leads. Two lead
# from In Progress to Done, and the one from Done back asks for a field with no default.
WORKFLOW = {
    "To Do": [("11", "Start", "In Progress"), ("12", "Start review", "In Review")],
    "In Progress": [
        ("21", "Stop", "To Do"),
        ("31", "Resolve", "Done"),
        ("32", "Won't do", "Done"),
    ],
    "In Review": [("31", "Resolve", "Done")],
    "Done": [("41", "Reopen", "To Do")],
}
NEEDS = {"41": {"customfield_10010": {"name": "Reason", "required": True}}}
NOT_THERE = (
    404,
    {"errorMessages": ["Issue does not exist or you do not have permission to see it."]},
)


def document(*lines: str) -> dict:
    """An Atlassian document of plain paragraphs, as Jira stores a comment."""
    return {
        "type": "doc",
        "version": 1,
        "content": [
            {"type": "paragraph", "content": [{"type": "text", "text": line}]} for line in lines
        ],
    }


def issue(key: str, summary: str, status: str = "To Do", category: str = "To Do", **extra) -> dict:
    fields = {
        "summary": summary,
        "status": {"name": status, "statusCategory": {"name": category}},
        "issuetype": {"name": "Task"},
        "priority": {"name": "Medium"},
        "assignee": {"displayName": "Ana", "accountId": "acc1"}
        if extra.get("assigned", True)
        else None,
        "reporter": {"displayName": "Ben"},
        "project": {"key": key.split("-")[0]},
        "labels": ["linux"],
        "created": "2026-09-20T09:00:00.000+0000",
        "updated": "2026-09-25T09:00:00.000+0000",
    }
    return {"id": str(10000 + int(key.split("-")[1])), "key": key, "fields": fields}


def page(page_id: str, title: str, space_id: str = "1") -> dict:
    return {
        "id": page_id,
        "title": title,
        "spaceId": space_id,
        "status": "current",
        "version": {"number": 3, "createdAt": "2026-09-24T10:00:00.000Z"},
        "_links": {"webui": f"/spaces/OPS/pages/{page_id}/{title.replace(' ', '+')}"},
    }


class FakeSite:
    """Jira and Confluence for one site, a few records of each.

    ``sent`` is each change asked for, as (method, path, body); ``refuse`` maps an issue's
    key to the reply a change to it gets instead; ``moved`` maps a key an issue once had to
    the one it has now; ``comments`` is each issue's comments, as documents, served
    ``page_size`` at a time.
    """

    def __init__(self) -> None:
        self.people = {"OPS": [ANA, BEN, BEA, CAL], "SEC": [ANA]}
        self.comments: dict[str, list[dict]] = {"OPS-1": [document("Seen it")]}
        self.page_size = 2
        self.moved = {"OLD-1": "OPS-1"}
        self.refuse: dict[str, tuple] = {}
        self.sent: list[tuple[str, str, dict]] = []
        self.issues = [issue(f"OPS-{n}", f"Patch web0{n}") for n in range(1, 6)]
        self.issues[1] = issue("OPS-2", "Rotate keys", "In Progress", "In Progress", assigned=False)
        self.description = "<p>Patch <strong>web01</strong> tonight.</p><ul><li>drain</li></ul>"
        self.spaces = [
            {
                "id": "1",
                "key": "OPS",
                "name": "Operations",
                "type": "global",
                "status": "current",
                "_links": {"webui": "/spaces/OPS"},
            },
            {
                "id": "2",
                "key": "~acc1",
                "name": "Ana",
                "type": "personal",
                "status": "current",
                "_links": {"webui": "/spaces/~acc1"},
            },
        ]
        self.pages = [page("101", "Runbook"), page("102", "On-call"), page("201", "Notes", "2")]
        self.body = "<h2>Restart</h2><p>Run <code>systemctl restart app</code>.</p>"
        self.requests: list[str] = []

    def __call__(self, request):
        url = unquote(request.url)
        self.requests.append(url)
        expected = base64.b64encode(f"{EMAIL}:{TOKEN}".encode()).decode()
        if request.headers.get("Authorization") != f"Basic {expected}":
            return (
                401,
                {"errorMessages": ["Client must be authenticated to access this resource."]},
            )
        parts = urlsplit(request.url)
        path = unquote(parts.path)
        query = {key: values[0] for key, values in parse_qs(parts.query).items()}
        if path.startswith("/rest/api/3/"):
            return self.jira(path.removeprefix("/rest/api/3"), query, request)
        if path.startswith("/wiki/"):
            return self.confluence(path.removeprefix("/wiki"), query)
        raise AssertionError(f"unexpected Atlassian request {url}")

    def jira(self, path: str, query: dict[str, str], request=None):
        if request is not None and request.method != "GET":
            return self.change(request, path)
        if path == "/myself":
            return (
                200,
                {
                    "accountId": "acc1",
                    "displayName": "Ana",
                    "emailAddress": EMAIL,
                    "active": True,
                    "timeZone": "Europe/London",
                },
            )
        if path == "/search/jql":
            if "order by" in query["jql"].lower() and query["jql"].lower().startswith("order by"):
                return (400, {"errorMessages": ["Unbounded JQL queries are not allowed here."]})
            start = int(query.get("nextPageToken", "0"))
            size = int(query.get("maxResults", "50"))
            chunk = self.issues[start : start + size]
            done = start + size >= len(self.issues)
            body = {"issues": chunk, "isLast": done}
            if not done:
                body["nextPageToken"] = str(start + size)
            return (200, body)
        if path.startswith("/issue/"):
            key, _slash, rest = path.removeprefix("/issue/").partition("/")
            found = self.issue(key)
            if found is None:
                return NOT_THERE
            return self.about(found, rest, query)
        if path == "/user/assignable/search":
            people = self.people.get(query["project"])
            if people is None:
                return (404, {"errorMessages": ["No project could be found with that key."]})
            start = query["query"].lower()
            return (
                200,
                [
                    person
                    for person in people
                    if person["displayName"].lower().startswith(start)
                    or person.get("emailAddress", "").lower().startswith(start)
                ],
            )
        if path == "/project/search":
            start = int(query.get("startAt", "0"))
            projects = [
                {"id": "1", "key": "OPS", "name": "Operations", "projectTypeKey": "software"},
                {"id": "2", "key": "SEC", "name": "Security", "projectTypeKey": "business"},
            ]
            chunk = projects[start : start + 1]  # one a page, to be paged through
            return (200, {"values": chunk, "isLast": start + 1 >= len(projects), "startAt": start})
        raise AssertionError(f"unexpected Jira path {path}")

    def issue(self, key: str) -> dict | None:
        """The issue with this key, or that had it before it moved."""
        key = self.moved.get(key, key)
        return next((item for item in self.issues if item["key"] == key), None)

    def about(self, found: dict, rest: str, query: dict[str, str]):
        """One issue, its comments a page at a time, or the moves it can make."""
        if not rest:
            if "renderedFields" not in query.get("expand", ""):
                return (200, found)
            return (200, {**found, "renderedFields": {"description": self.description}})
        if rest == "comment":
            said = self.comments.get(found["key"], [])
            start = int(query.get("startAt", "0"))
            size = min(int(query.get("maxResults", "100")), self.page_size)
            chunk = [{"id": str(n), "body": body} for n, body in enumerate(said)]
            return (
                200,
                {
                    "comments": chunk[start : start + size],
                    "startAt": start,
                    "maxResults": size,
                    "total": len(said),
                },
            )
        if rest == "transitions":
            status = found["fields"]["status"]["name"]
            moves = []
            for number, name, leads_to in WORKFLOW.get(status, []):
                move = {"id": number, "name": name, "to": {"name": leads_to}, "isAvailable": True}
                if query.get("expand") == "transitions.fields":
                    move["fields"] = NEEDS.get(number, {})
                moves.append(move)
            return (200, {"transitions": moves})
        raise AssertionError(f"unexpected Jira path /issue/{found['key']}/{rest}")

    def change(self, request, path: str):
        """A change to an issue, made as Jira makes it, or refused as ``refuse`` says."""
        body = json_body(request)
        self.sent.append((request.method, path, body))
        key, _slash, rest = path.removeprefix("/issue/").partition("/")
        found = self.issue(key) if path.startswith("/issue/") else None
        if found is None:
            return NOT_THERE
        if found["key"] in self.refuse:
            return self.refuse[found["key"]]
        fields = found["fields"]
        if (request.method, rest) == ("PUT", "assignee"):
            everyone = {person["accountId"]: person for person in self.people["OPS"]}
            if body["accountId"] is not None and body["accountId"] not in everyone:
                return (400, {"errorMessages": [], "errors": {"assignee": "User does not exist."}})
            fields["assignee"] = everyone.get(body["accountId"])
            return (204, b"")
        if (request.method, rest) == ("PUT", ""):
            for operation in body["update"]["labels"]:
                if "add" in operation:
                    fields["labels"].append(operation["add"])
                else:
                    fields["labels"].remove(operation["remove"])
            return (204, b"")
        if (request.method, rest) == ("POST", "transitions"):
            wanted = body["transition"]["id"]
            moves = {number: leads_to for number, _name, leads_to in WORKFLOW[_status(found)]}
            if wanted not in moves:
                return (400, {"errorMessages": ["Transition id is not valid for this issue."]})
            if wanted in NEEDS:
                return (400, {"errorMessages": [], "errors": {"reason": "Reason is required."}})
            fields["status"] = {"name": moves[wanted], "statusCategory": {"name": moves[wanted]}}
            return (204, b"")
        if (request.method, rest) == ("POST", "comment"):
            self.comments.setdefault(found["key"], []).append(body["body"])
            return (201, {"id": "9", "body": body["body"]})
        raise AssertionError(f"unexpected Jira change {request.method} {path}")

    def confluence(self, path: str, query: dict[str, str]):
        if path == "/api/v2/spaces":
            if "keys" in query:
                return (200, {"results": [s for s in self.spaces if s["key"] == query["keys"]]})
            if query.get("cursor") == "2":
                return (200, {"results": self.spaces[1:], "_links": {}})
            return (
                200,
                {"results": self.spaces[:1], "_links": {"next": "/wiki/api/v2/spaces?cursor=2"}},
            )
        if path.startswith("/api/v2/spaces/") and path.endswith("/pages"):
            space = path.split("/")[4]
            return (
                200,
                {"results": self._titled([p for p in self.pages if p["spaceId"] == space], query)},
            )
        if path == "/api/v2/pages":
            return (200, {"results": self._titled(self.pages, query)})
        if path.startswith("/api/v2/pages/"):
            found = next((p for p in self.pages if p["id"] == path.rsplit("/", 1)[1]), None)
            if found is None:
                return (
                    404,
                    {"errors": [{"status": 404, "title": "Not Found", "detail": "no such page"}]},
                )
            return (
                200,
                {**found, "body": {"storage": {"representation": "storage", "value": self.body}}},
            )
        if path == "/rest/api/search":
            hit = {
                "content": {"id": "101", "type": "page", "title": "Runbook"},
                "title": "Runbook",
                "url": "/spaces/OPS/pages/101/Runbook",
                "resultGlobalContainer": {"title": "Operations"},
                "lastModified": "2026-09-24T10:00:00.000Z",
                "excerpt": "restart the\n app",
            }
            return (200, {"results": [hit], "_links": {}})
        raise AssertionError(f"unexpected Confluence path {path}")

    @staticmethod
    def _titled(pages: list[dict], query: dict[str, str]) -> list[dict]:
        title = query.get("title")
        return [p for p in pages if title is None or p["title"] == title]


def _status(found: dict) -> str:
    return found["fields"]["status"]["name"]
