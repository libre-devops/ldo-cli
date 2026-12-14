from datetime import UTC, datetime, timedelta, timezone

import pytest

from fakes.http import fake_session
from fakes.ids import TENANT
from fakes.incidents import Queue, alert, incident, query
from fakes.tokens import StaticTokens
from libre_devops_helpers.core.errors import (
    ApiError,
    ConfigError,
    InputError,
    NotFoundError,
)
from libre_devops_helpers.microsoft.incidents import (
    OPEN_STATUSES,
    Incident,
    IncidentsClient,
    changes,
    most_severe,
    newest,
    severities_from,
    summarise,
)
from libre_devops_helpers.microsoft.incidents import client as client_module
from libre_devops_helpers.microsoft.incidents.changes import Asked

BST = timezone(timedelta(hours=1))


def incidents_client(handler):
    session, adapter = fake_session(handler)
    return IncidentsClient.create(StaticTokens(), TENANT, session=session), adapter


def test_the_window_statuses_and_severities_become_one_graph_filter():
    client, adapter = incidents_client(lambda request: (200, {"value": [incident(1)]}))
    found = client.incidents(
        start=datetime(2026, 9, 24, tzinfo=BST),
        end=datetime(2026, 9, 25, tzinfo=BST),
        statuses=OPEN_STATUSES,
        severities=("high",),
    )
    assert [item.id for item in found.incidents] == ["1"]
    sent = query(adapter.requests[0])
    assert sent["$filter"] == (
        "createdDateTime ge 2026-09-23T23:00:00Z and createdDateTime lt 2026-09-24T23:00:00Z"
        " and (status eq 'active' or status eq 'inProgress' or status eq 'awaitingAction')"
        " and severity eq 'high'"
    )
    assert (sent["$expand"], sent["$top"]) == ("alerts", "50")


def test_without_filters_nothing_is_filtered_and_updated_windows_use_the_update_time():
    client, adapter = incidents_client(lambda request: (200, {"value": []}))
    client.incidents()
    assert "$filter" not in query(adapter.requests[0])
    client.incidents(start=datetime(2026, 9, 1, tzinfo=UTC), by="lastUpdateDateTime")
    assert query(adapter.requests[1])["$filter"] == "lastUpdateDateTime ge 2026-09-01T00:00:00Z"
    with pytest.raises(InputError, match="created or updated"):
        client.incidents(by="closedDateTime")
    with pytest.raises(InputError, match="unknown incident status"):
        client.incidents(statuses=("open",))


def test_pages_are_followed_and_a_runaway_listing_is_stopped(monkeypatch):
    def handler(request):
        if "page=2" in request.url:
            return (200, {"value": [incident(3)]})
        return (
            200,
            {
                "value": [incident(1), incident(2)],
                "@odata.nextLink": "https://graph.microsoft.com/v1.0/security/incidents?page=2",
            },
        )

    client, _ = incidents_client(handler)
    found = client.incidents()
    assert [item.id for item in found.incidents] == ["1", "2", "3"]
    assert not found.truncated
    monkeypatch.setattr(client_module, "MAX_INCIDENTS", 2)
    stopped = client.incidents()
    assert len(stopped.incidents) == 2
    assert stopped.truncated


def test_sources_are_matched_on_the_alerts():
    records = [
        incident(1, sources=("microsoftDefenderForEndpoint",)),
        incident(2, sources=("microsoftSentinel",)),
        incident(3, sources=("microsoftDefenderForOffice365", "microsoftSentinel")),
    ]
    client, _ = incidents_client(lambda request: (200, {"value": records}))
    found = client.incidents(sources=("microsoftSentinel",))
    assert [item.id for item in found.incidents] == ["2", "3"]
    assert found.incidents[1].source_names == ("Office 365", "Sentinel")


def test_one_incident_is_read_with_its_alerts_and_evidence():
    record = incident(
        42,
        alerts=[
            alert(
                evidence=[
                    {
                        "@odata.type": "#microsoft.graph.security.deviceEvidence",
                        "deviceDnsName": "web01",
                    },
                    {
                        "@odata.type": "#microsoft.graph.security.userEvidence",
                        "userAccount": {"userPrincipalName": "ana@example.com"},
                    },
                    {
                        "@odata.type": "#microsoft.graph.security.ipEvidence",
                        "ipAddress": "203.0.113.7",
                    },
                    "not a dict",
                ]
            ),
            alert(
                "microsoftSentinel",
                evidence=[
                    {"@odata.type": "#microsoft.graph.security.deviceEvidence", "hostName": "web01"}
                ],
            ),
        ],
    )
    client, adapter = incidents_client(lambda request: (200, record))
    found = client.incident("42")
    assert found.devices == ("web01",)
    assert found.users == ("ana@example.com",)
    assert found.source_names == ("Endpoint", "Sentinel")
    assert adapter.requests[0].url.split("?")[0].endswith("/v1.0/security/incidents/42")


def test_an_incident_id_must_be_a_number_and_exist():
    client, _ = incidents_client(lambda request: (404, {"error": {"code": "NotFound"}}))
    with pytest.raises(InputError, match="not an incident id"):
        client.incident("../users")
    with pytest.raises(NotFoundError, match="no incident 7"):
        client.incident("7")


def test_a_missing_scope_says_what_the_token_needs():
    denied = (403, {"error": {"code": "Forbidden", "message": "Missing scopes"}})
    client, _ = incidents_client(lambda request: denied)
    for call in (lambda: client.incidents(), lambda: client.incident("1")):
        with pytest.raises(ApiError) as caught:
            call()
        assert "SecurityIncident.Read.All" in (caught.value.hint or "")


def made(records: list[dict]) -> list[Incident]:
    return [Incident.from_graph(record) for record in records]


def test_ordering_by_severity_then_newest_and_by_newest():
    found = made(
        [
            incident(1, severity="low", created="2026-09-24T10:00:00Z"),
            incident(2, severity="high", created="2026-09-24T08:00:00Z"),
            incident(3, severity="high", created="2026-09-24T09:00:00Z"),
            incident(4, severity="unknown", created="2026-09-24T11:00:00Z", createdDateTime=None),
        ]
    )
    assert [item.id for item in most_severe(found)] == ["3", "2", "1", "4"]
    assert [item.id for item in newest(found)] == ["1", "3", "2", "4"]


def test_summary_counts_by_severity_status_and_source():
    counts = summarise(
        made(
            [
                incident(1, severity="high", sources=("microsoftSentinel",)),
                incident(2, severity="high", status="resolved"),
                incident(
                    3, severity="low", sources=("microsoftSentinel", "microsoftDefenderForEndpoint")
                ),
            ]
        )
    )
    assert counts.total == 3
    assert counts.by_severity == {"high": 2, "low": 1}
    assert counts.by_status == {"active": 2, "resolved": 1}
    assert counts.by_source == {"Sentinel": 2, "Endpoint": 2}


def test_severities_at_or_above_a_minimum():
    assert severities_from("medium") == ("high", "medium")
    assert severities_from("INFORMATIONAL") == ("high", "medium", "low", "informational")
    with pytest.raises(InputError, match="unknown severity"):
        severities_from("critical")


def test_an_incident_knows_whether_it_is_open():
    assert Incident.from_graph(incident(1, status="awaitingAction")).open
    assert not Incident.from_graph(incident(1, status="resolved")).open


def test_a_suspended_service_keeps_its_own_hint():
    suspended = (403, {"error": {"code": "Unauthorized", "message": "Account mode: Suspended"}})
    client, _ = incidents_client(lambda request: suspended)
    with pytest.raises(ApiError) as caught:
        client.incidents()
    assert "suspended in this tenant" in (caught.value.hint or "")


def test_an_incident_carries_what_changing_it_reads():
    record = incident(
        5,
        customTags=["pci"],
        systemTags=["Ransomware"],
        resolvingComment="a drill",
        comments=[{"comment": "seen it"}, {"comment": "and again"}],
        redirectIncidentId="9",
    )
    found = Incident.from_graph(record)
    assert found.tags == ("pci", "Ransomware")
    assert found.custom_tags == ("pci",)
    assert found.resolving_comment == "a drill"
    assert found.comments == ("seen it", "and again")
    assert found.redirected_to == "9"
    bare = Incident.from_graph({"id": "6"})
    assert (bare.custom_tags, bare.resolving_comment, bare.comments, bare.redirected_to) == (
        (),
        "",
        (),
        "",
    )


@pytest.mark.parametrize("given", ["INC-7", "7/alerts", "", "\u00b2", "7 8", "-7", "7.0"])
def test_only_a_number_is_an_incident_id(given):
    client, adapter = incidents_client(Queue(incident(7)))
    with pytest.raises(InputError, match="is not an incident id"):
        client.incident(given)
    assert adapter.requests == []


def test_an_incident_id_is_written_one_way():
    client, adapter = incidents_client(Queue(incident(7)))
    assert client.incident("007", alerts=False).id == "7"
    assert adapter.requests[0].url.endswith("/v1.0/security/incidents/7")


def test_an_incident_is_read_without_its_alerts_when_only_it_is_wanted():
    client, adapter = incidents_client(Queue(incident(5)))
    assert client.incident(" 5 ", alerts=False).id == "5"
    assert client.incident("5").id == "5"
    assert [query(request) for request in adapter.requests] == [{}, {"$expand": "alerts"}]
    assert adapter.requests[0].url.endswith("/v1.0/security/incidents/5")


def test_a_change_is_one_patch_then_the_comment():
    queue = Queue(incident(5))
    client, adapter = incidents_client(queue)
    asked = Asked(status="inProgress", assigned_to="ana@example.com", comment="mine")
    client.change(changes.plan(client.incident("5"), asked))
    assert queue.sent == [
        ("PATCH", "5", {"assignedTo": "ana@example.com", "status": "inProgress"}),
        (
            "POST",
            "5",
            {"@odata.type": "microsoft.graph.security.alertComment", "comment": "mine"},
        ),
    ]
    assert [request.url.rsplit("/v1.0", 1)[1] for request in adapter.requests[1:]] == [
        "/security/incidents/5",
        "/security/incidents/5/comments",
    ]
    again = changes.plan(client.incident("5"), asked)
    assert again.changes == ()


def test_only_what_a_plan_holds_is_sent():
    queue = Queue(incident(5), incident(6))
    client, _adapter = incidents_client(queue)
    client.change(changes.plan(client.incident("5"), Asked(comment="mine")))
    client.change(changes.plan(client.incident("6"), Asked(status="active")))
    assert [(method, number) for method, number, _body in queue.sent] == [("POST", "5")]


def test_an_answer_with_no_body_is_a_change_made():
    def handler(request):
        return (200, incident(5)) if request.method == "GET" else (204, b"")

    client, adapter = incidents_client(handler)
    client.change(changes.plan(client.incident("5"), Asked(status="inProgress", comment="mine")))
    assert [request.method for request in adapter.requests] == ["GET", "PATCH", "POST"]


def test_a_comment_is_sent_once_when_the_service_answers_with_an_error():
    # Sent again after a 503 or a timeout, a comment that was added the first time is there
    # twice. A second run adds it only if it is not there by then.
    asked: list[str] = []

    def handler(request):
        asked.append(request.method)
        if request.method == "GET":
            return (200, incident(5))
        return (503, {"error": {"code": "ServiceUnavailable", "message": "try later"}})

    client, _adapter = incidents_client(handler)
    with pytest.raises(ApiError) as caught:
        client.change(changes.plan(client.incident("5"), Asked(comment="mine")))
    assert caught.value.status == 503
    assert asked == ["GET", "POST"]


def test_a_change_refused_says_what_changing_needs():
    denied = (403, {"error": {"code": "Forbidden", "message": "no"}})
    client, _adapter = incidents_client(Queue(incident(5), refuse={"5": denied}))
    planned = changes.plan(client.incident("5"), Asked(status="inProgress"))
    with pytest.raises(ApiError) as caught:
        client.change(planned)
    assert caught.value.hint == client_module.WRITE_HINT
    assert "SecurityIncident.ReadWrite.All" in client_module.WRITE_HINT
    assert "Security Operator" in client_module.WRITE_HINT


def test_a_change_that_fails_otherwise_keeps_its_own_error():
    broken = (500, {"error": {"code": "Broken", "message": "try later"}})
    client, _adapter = incidents_client(Queue(incident(5), refuse={"5": broken}))
    with pytest.raises(ApiError) as caught:
        client.change(changes.plan(client.incident("5"), Asked(comment="mine")))
    assert caught.value.status == 500
    assert caught.value.hint != client_module.WRITE_HINT


def test_a_plan_for_something_that_is_not_an_incident_is_not_sent():
    queue = Queue(incident(5))
    client, _adapter = incidents_client(queue)
    planned = changes.plan(Incident.from_graph(incident(5, id="5/../6")), Asked(comment="mine"))
    with pytest.raises(InputError, match="is not an incident id"):
        client.change(planned)
    assert queue.sent == []


def test_the_signed_in_user_is_who_me_is():
    client, adapter = incidents_client(Queue(me="ana@example.com"))
    assert client.signed_in_user() == "ana@example.com"
    assert query(adapter.requests[0]) == {"$select": "userPrincipalName"}


@pytest.mark.parametrize(
    "reply",
    [
        (400, {"error": {"code": "BadRequest", "message": "/me needs a user"}}),
        (404, {"error": {"code": "NotFound", "message": "no"}}),
        (200, {"userPrincipalName": None}),
    ],
    ids=["an app", "nobody", "no name"],
)
def test_an_app_is_nobody_to_assign_an_incident_to(reply):
    client, _adapter = incidents_client(lambda request: reply)
    with pytest.raises(ConfigError, match="signs in as an app") as caught:
        client.signed_in_user()
    assert caught.value.hint == "name the owner with --to"


def test_being_refused_who_me_is_explains_the_scope():
    denied = (403, {"error": {"code": "Forbidden", "message": "no"}})
    client, _adapter = incidents_client(lambda request: denied)
    with pytest.raises(ApiError) as caught:
        client.signed_in_user()
    assert caught.value.hint == client_module.SCOPE_HINT
