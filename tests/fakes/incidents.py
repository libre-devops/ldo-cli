"""Graph security API incidents and alerts, shaped as the real API returns them."""

from urllib.parse import parse_qs, urlsplit

from fakes.http import json_body

WEB = "https://security.microsoft.com/incidents"
PATH = "/v1.0/security/incidents"


def alert(source: str = "microsoftDefenderForEndpoint", *, severity: str = "high", **extra) -> dict:
    record = {
        "id": f"da-{source}-{severity}",
        "title": f"{severity} alert from {source}",
        "severity": severity,
        "status": "new",
        "serviceSource": source,
        "detectionSource": "antivirus",
        "createdDateTime": "2026-09-24T09:00:00Z",
        "evidence": [],
    }
    record.update(extra)
    return record


def incident(
    number: int,
    *,
    severity: str = "high",
    status: str = "active",
    created: str = "2026-09-24T09:00:00Z",
    sources: tuple[str, ...] = ("microsoftDefenderForEndpoint",),
    **extra,
) -> dict:
    record = {
        "id": str(number),
        "displayName": f"Incident {number}",
        "severity": severity,
        "status": status,
        "createdDateTime": created,
        "lastUpdateDateTime": created,
        "assignedTo": None,
        "classification": "unknown",
        "determination": "unknown",
        "incidentWebUrl": f"{WEB}/{number}",
        "customTags": [],
        "systemTags": [],
        "alerts": [alert(source, severity=severity) for source in sources],
    }
    record.update(extra)
    return record


def query(request) -> dict[str, str]:
    return {key: values[0] for key, values in parse_qs(urlsplit(request.url).query).items()}


class Queue:
    """Incidents that can be read and changed, as Graph's security API serves them.

    ``sent`` is each change asked for, as (method, incident id, body); ``refuse`` maps an
    incident's id to the reply a change to it gets instead; ``me`` is who is signed in
    (None for an app, which Graph has no ``/me`` for).
    """

    def __init__(self, *records: dict, me: str | None = "ana@example.com", refuse=None):
        self.records = {record["id"]: record for record in records}
        self.me = me
        self.refuse = refuse or {}
        self.read: list[str] = []
        self.sent: list[tuple[str, str, dict]] = []

    def __call__(self, request):
        path = urlsplit(request.url).path
        if path == "/v1.0/me":
            if self.me is None:
                return (400, {"error": {"code": "BadRequest", "message": "/me needs a user"}})
            return (200, {"userPrincipalName": self.me})
        if not path.startswith(f"{PATH}/"):
            raise AssertionError(f"unexpected request {request.method} {request.url}")
        number, _slash, rest = path.removeprefix(f"{PATH}/").partition("/")
        if number != number.lstrip("0"):
            # Graph is only ever asked for an id written one way.
            raise AssertionError(f"unexpected request {request.method} {request.url}")
        record = self.records.get(number)
        if record is None:
            return (404, {"error": {"code": "NotFound", "message": "no such incident"}})
        if request.method == "GET" and not rest:
            self.read.append(request.url)
            return (200, record)
        return self.change(request, number, rest, record)

    def change(self, request, number: str, rest: str, record: dict):
        body = json_body(request)
        self.sent.append((request.method, number, body))
        if number in self.refuse:
            return self.refuse[number]
        if request.method == "PATCH" and not rest:
            record.update(body)
            return (200, record)
        if request.method == "POST" and rest == "comments":
            comments = record.setdefault("comments", [])
            comments.append({"comment": body["comment"], "createdByDisplayName": self.me})
            return (200, {"value": comments})
        raise AssertionError(f"unexpected request {request.method} {request.url}")
