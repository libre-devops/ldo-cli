import json
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from urllib.parse import parse_qs, urlsplit

import pytest
import requests

from fakes.http import Text, fake_session, json_body
from libre_devops_helpers.core.errors import ApiError
from libre_devops_helpers.core.http import (
    ApiClient,
    _kusto_fields,
    kusto_place,
    retry_after_seconds,
)

BASE = "https://graph.microsoft.com"


def client(handler, **options):
    session, adapter = fake_session(handler)
    sleeps: list[float] = []
    api = ApiClient(BASE, lambda: "tok", session=session, sleep=sleeps.append, **options)
    return api, adapter, sleeps


def test_get_sends_bearer_token_and_encoded_query():
    api, adapter, _ = client(lambda request: (200, {"ok": True}))
    assert api.get("/v1.0/devices", params={"$filter": "displayName eq 'web 01'"}) == {"ok": True}
    request = adapter.requests[0]
    assert request.headers["Authorization"] == "Bearer tok"
    assert request.headers["User-Agent"].startswith("ldo/")
    query = parse_qs(urlsplit(request.url).query)
    assert query == {"$filter": ["displayName eq 'web 01'"]}
    assert "%20" in request.url


def test_retries_on_429_honouring_retry_after():
    replies = iter([(429, {}, {"Retry-After": "7"}), (200, {"ok": True})])
    api, adapter, sleeps = client(lambda request: next(replies))
    assert api.get("/x") == {"ok": True}
    assert sleeps == [7.0]
    assert len(adapter.requests) == 2


def test_gives_up_after_max_attempts_on_5xx():
    api, adapter, sleeps = client(lambda request: (503, {}), max_attempts=3)
    with pytest.raises(ApiError) as caught:
        api.get("/x")
    assert caught.value.status == 503
    assert len(adapter.requests) == 3
    assert len(sleeps) == 2


def test_403_is_not_retried_and_carries_the_api_error_details():
    body = {"error": {"code": "Authorization_RequestDenied", "message": "Insufficient privileges"}}
    api, adapter, _ = client(lambda request: (403, body, {"request-id": "abc-123"}))
    with pytest.raises(ApiError) as caught:
        api.get("/x")
    error = caught.value
    assert (error.status, error.code, error.request_id) == (
        403,
        "Authorization_RequestDenied",
        "abc-123",
    )
    assert "Insufficient privileges" in str(error)
    assert error.hint
    assert "role or permission" in error.hint
    assert len(adapter.requests) == 1


def test_a_403_from_a_suspended_service_says_so():
    # Defender for Endpoint's reply when the tenant's licence or trial has ended.
    body = {
        "error": {"code": "Unauthorized", "message": "reason of failure: Suspended account mode"}
    }
    api, _, _ = client(lambda request: (403, body))
    with pytest.raises(ApiError) as caught:
        api.get("/x")
    assert "suspended" in (caught.value.hint or "")


def test_an_apis_own_error_codes_get_the_hints_it_gives_them():
    body = {"error": {"code": "NeedsLicence", "message": "Forbidden"}}
    api, _, _ = client(lambda request: (403, body), error_hints={"NeedsLicence": "buy one"})
    with pytest.raises(ApiError) as caught:
        api.get("/x")
    assert caught.value.hint == "buy one"


def test_connection_errors_are_retried_then_reported():
    api, adapter, _ = client(lambda request: requests.ConnectionError("down"), max_attempts=2)
    with pytest.raises(ApiError, match="after 2 attempts"):
        api.get("/x")
    assert len(adapter.requests) == 2


def test_redirects_are_not_followed():
    api, adapter, _ = client(lambda request: (302, {}, {"Location": "https://elsewhere.test/"}))
    with pytest.raises(ApiError) as caught:
        api.get("/x")
    assert caught.value.status == 302
    assert len(adapter.requests) == 1


def test_get_all_follows_next_links():
    def handler(request):
        if "page=2" in request.url:
            return (200, {"value": [{"id": "b"}]})
        return (200, {"value": [{"id": "a"}], "@odata.nextLink": f"{BASE}/v1.0/devices?page=2"})

    api, _, _ = client(handler)
    assert [item["id"] for item in api.get_all("/v1.0/devices")] == ["a", "b"]


def test_a_next_link_to_another_host_is_refused():
    api, adapter, _ = client(
        lambda request: (200, {"value": [], "@odata.nextLink": "https://evil.test/steal"})
    )
    with pytest.raises(ApiError, match="refusing to send a token"):
        list(api.get_all("/v1.0/devices"))
    assert len(adapter.requests) == 1


def test_a_next_link_that_names_the_default_port_is_followed():
    # Resource Manager's next links name :443, which is where https goes anyway.
    def handler(request):
        if "page=2" in request.url:
            return (200, {"value": [{"id": "b"}]})
        link = "https://GRAPH.microsoft.com:443/v1.0/devices?page=2"
        return (200, {"value": [{"id": "a"}], "@odata.nextLink": link})

    api, _, _ = client(handler)
    assert [item["id"] for item in api.get_all("/v1.0/devices")] == ["a", "b"]


@pytest.mark.parametrize(
    "link",
    [
        "https://graph.microsoft.com:8443/v1.0/devices",
        "http://graph.microsoft.com/v1.0/devices",
        "https://graph.microsoft.com@evil.test/v1.0/devices",
        "https://graph.microsoft.com:notaport/v1.0/devices",
    ],
    ids=["other-port", "plain-http", "userinfo", "bad-port"],
)
def test_a_next_link_to_another_port_scheme_or_disguised_host_is_refused(link):
    api, _, _ = client(lambda request: (200, {}))
    with pytest.raises(ApiError, match="refusing to send a token"):
        api.url(link)


def test_base_url_must_be_https():
    with pytest.raises(ValueError, match="https"):
        ApiClient("http://graph.microsoft.com", lambda: "tok")


def test_retry_after_accepts_an_http_date():
    response = requests.Response()
    later = datetime.now(UTC) + timedelta(seconds=30)
    response.headers["Retry-After"] = format_datetime(later, usegmt=True)
    seconds = retry_after_seconds(response)
    assert seconds is not None
    assert 25 <= seconds <= 30


def test_post_sends_json_and_is_retried_like_a_get():
    replies = iter([(503, {}), (200, {"rows": 1})])
    api, adapter, sleeps = client(lambda request: next(replies))
    assert api.post("/query", {"Query": "x"}) == {"rows": 1}
    assert [json_body(request) for request in adapter.requests] == [{"Query": "x"}] * 2
    assert adapter.requests[0].headers["Content-Type"] == "application/json"
    assert len(sleeps) == 1


def test_content_is_sent_as_it_is_with_the_type_the_caller_gives():
    api, adapter, _ = client(lambda request: (201, {"id": "new"}))
    zipped = b"PK\x03\x04 not really a zip"
    sent = api.request(
        "POST",
        "/v1.0/appCatalogs/teamsApps",
        headers={"Content-Type": "application/zip"},
        content=zipped,
        idempotent=False,
    )
    assert sent == {"id": "new"}
    request = adapter.requests[0]
    assert request.body == zipped
    assert request.headers["Content-Type"] == "application/zip"


def test_a_request_with_two_bodies_is_a_callers_mistake():
    api, adapter, _ = client(lambda request: (200, {}))
    with pytest.raises(ValueError, match="one body"):
        api.request("POST", "/x", json_body={"a": 1}, content=b"x")
    assert adapter.requests == []


@pytest.mark.parametrize("status", [408, 500, 502, 503, 504])
def test_a_request_that_is_not_idempotent_is_not_sent_again_after_an_error(status):
    api, adapter, sleeps = client(lambda request: (status, {}))
    with pytest.raises(ApiError) as caught:
        api.request("POST", "/comments", json_body={"comment": "x"}, idempotent=False)
    assert caught.value.status == status
    assert len(adapter.requests) == 1
    assert sleeps == []


@pytest.mark.parametrize(
    "failure",
    [requests.ConnectionError("down"), requests.Timeout("slow"), requests.ReadTimeout("slow")],
    ids=["dropped", "timeout", "read timeout"],
)
def test_a_request_that_is_not_idempotent_is_not_sent_again_with_no_answer(failure):
    api, adapter, sleeps = client(lambda request: failure)
    with pytest.raises(ApiError, match=r"POST /comments failed: \w+$") as caught:
        api.request("POST", "/comments", json_body={"comment": "x"}, idempotent=False)
    assert "not sent again" in (caught.value.hint or "")
    assert len(adapter.requests) == 1
    assert sleeps == []


def test_a_request_that_is_not_idempotent_is_sent_again_when_it_was_not_taken():
    replies = iter([(429, {}, {"Retry-After": "2"}), (200, {"ok": True})])
    api, adapter, sleeps = client(lambda request: next(replies))
    sent = api.request("POST", "/comments", json_body={"comment": "x"}, idempotent=False)
    assert sent == {"ok": True}
    assert len(adapter.requests) == 2
    assert sleeps == [2.0]


def test_a_request_that_is_not_idempotent_still_gives_up_on_429s():
    api, adapter, _sleeps = client(lambda request: (429, {}), max_attempts=3)
    with pytest.raises(ApiError) as caught:
        api.request("POST", "/comments", json_body={"comment": "x"}, idempotent=False)
    assert caught.value.status == 429
    assert len(adapter.requests) == 3


def test_get_all_follows_arm_style_next_links():
    def handler(request):
        if "page=2" in request.url:
            return (200, {"value": [{"id": "b"}]})
        return (200, {"value": [{"id": "a"}], "nextLink": f"{BASE}/subscriptions?page=2"})

    api, _, _ = client(handler)
    items = api.get_all("/subscriptions", next_link="nextLink")
    assert [item["id"] for item in items] == ["a", "b"]


def test_a_tokenless_client_may_use_http_only_on_a_local_address():
    assert ApiClient("http://169.254.169.254/x", None, allow_http=True).base_url
    assert ApiClient("http://127.0.0.1:41000/msi", None, allow_http=True).base_url
    with pytest.raises(ValueError, match="https"):
        ApiClient("http://login.example.test", None, allow_http=True)
    with pytest.raises(ValueError, match="https"):
        ApiClient("http://169.254.169.254/x", lambda: "tok", allow_http=True)


def test_a_tokenless_client_sends_no_authorization_header():
    session, adapter = fake_session(lambda request: (200, {}))
    ApiClient(BASE, None, session=session).get("/x")
    assert "Authorization" not in adapter.requests[0].headers


def test_an_oauth_error_body_is_read():
    body = {"error": "invalid_client", "error_description": "AADSTS700016: App not found.\nx"}
    api, _, _ = client(lambda request: (400, body))
    with pytest.raises(ApiError) as caught:
        api.get("/x")
    assert caught.value.code == "invalid_client"
    assert str(caught.value).endswith("invalid_client: AADSTS700016: App not found.")


def test_json_inside_a_graph_error_message_is_unwrapped():
    # Graph's shape when a PIM call lacks its scope.
    inner = '{"errorCode":"PermissionScopeNotGranted","message":"missing scope RoleX"}'
    body = {"error": {"code": "UnknownError", "message": inner}}
    api, _, _ = client(lambda request: (403, body))
    with pytest.raises(ApiError) as caught:
        api.get("/x")
    assert str(caught.value) == (
        "API: HTTP 403 UnknownError: PermissionScopeNotGranted: missing scope RoleX"
    )
    assert "lacks the permission" in (caught.value.hint or "")


def test_intunes_doubly_nested_401_is_unwrapped_and_hinted_as_a_permission_problem():
    innermost = (
        '{\r\n  "_version": 3,\r\n  "Message": "An error has occurred - Operation ID: 0"\r\n}'
    )
    middle = json.dumps({"ErrorCode": "Forbidden", "Message": innermost})
    api, _, _ = client(
        lambda request: (401, {"error": {"code": "UnknownError", "message": middle}})
    )
    with pytest.raises(ApiError) as caught:
        api.get("/x")
    assert str(caught.value) == (
        "API: HTTP 401 UnknownError: Forbidden: An error has occurred - Operation ID: 0"
    )
    assert "lacks the permission" in (caught.value.hint or "")


def test_a_firewall_block_is_flattened_to_one_line_and_hinted():
    # Key Vault's reply when its network rules do not allow the caller's address.
    message = (
        "Client address is not authorized and caller is not a trusted service.\n"
        "Client address: 203.0.113.9\n"
        "Vault: kv-app"
    )
    api, _, _ = client(lambda request: (403, {"error": {"code": "Forbidden", "message": message}}))
    with pytest.raises(ApiError) as caught:
        api.get("/x")
    assert "\n" not in str(caught.value)
    assert "Client address: 203.0.113.9 Vault: kv-app" in str(caught.value)
    assert "firewall" in (caught.value.hint or "")


def test_a_very_long_message_is_capped():
    api, _, _ = client(lambda request: (400, {"error": {"code": "Bad", "message": "x" * 5000}}))
    with pytest.raises(ApiError) as caught:
        api.get("/x")
    assert len(str(caught.value)) < 500
    assert str(caught.value).endswith("...")


class Refreshable:
    """A token source that hands out a new token after each refresh()."""

    def __init__(self) -> None:
        self.generation = 1
        self.calls = 0

    def __call__(self) -> str:
        self.calls += 1
        return f"tok{self.generation}"

    def refresh(self) -> None:
        self.generation += 1


def refreshable_client(handler):
    session, adapter = fake_session(handler)
    source = Refreshable()
    return ApiClient(BASE, source, session=session, sleep=lambda _: None), adapter, source


def test_a_401_is_retried_once_with_a_fresh_token():
    def handler(request):
        if request.headers["Authorization"] == "Bearer tok1":
            return (401, {"error": {"code": "InvalidAuthenticationToken"}})
        return (200, {"ok": True})

    api, adapter, _ = refreshable_client(handler)
    assert api.get("/v1.0/me") == {"ok": True}
    assert [r.headers["Authorization"] for r in adapter.requests] == ["Bearer tok1", "Bearer tok2"]


def test_a_second_401_is_reported_not_retried_again():
    api, adapter, _ = refreshable_client(
        lambda request: (401, {"error": {"code": "InvalidAuthenticationToken"}})
    )
    with pytest.raises(ApiError) as caught:
        api.get("/v1.0/me")
    assert caught.value.status == 401
    assert len(adapter.requests) == 2


def test_a_plain_token_callable_gets_no_401_retry():
    api, adapter, _ = client(lambda request: (401, {"error": {"code": "Unauthorized"}}))
    with pytest.raises(ApiError):
        api.get("/v1.0/me")
    assert len(adapter.requests) == 1


def test_a_claims_challenge_says_to_sign_in_again():
    challenge = {"WWW-Authenticate": 'Bearer realm="", error="insufficient_claims", claims="e30="'}
    api, _, _ = refreshable_client(lambda request: (401, {"error": {"code": "x"}}, challenge))
    with pytest.raises(ApiError) as caught:
        api.get("/v1.0/me")
    assert "claims challenge" in (caught.value.hint or "")


def test_ensure_token_fetches_it_without_a_request():
    api, adapter, source = refreshable_client(lambda request: (200, {}))
    api.ensure_token()
    assert source.calls == 1
    assert adapter.requests == []
    ApiClient(BASE, None).ensure_token()  # no token, nothing to do


def test_get_text_returns_a_plain_text_body_and_retries_like_a_get():
    replies = iter([(503, {}), (200, b"line one\nline two\n", {"Content-Type": "text/plain"})])
    api, adapter, sleeps = client(lambda request: next(replies))
    assert api.get_text("/output", params={"api-version": "1"}) == "line one\nline two\n"
    assert len(adapter.requests) == 2
    assert len(sleeps) == 1


def test_each_call_goes_through_the_network_rules(monkeypatch):
    from libre_devops_helpers.core import network

    api, adapter, _ = client(lambda request: (200, {}))
    # The environment names a proxy but NO_PROXY sends this host direct: requests, left to
    # itself, would still read the proxy back in. Told "direct" outright, it cannot.
    monkeypatch.setenv("HTTPS_PROXY", "http://env-proxy:8080")
    monkeypatch.setenv("NO_PROXY", "graph.microsoft.com")
    api.get("/v1.0/me")
    assert adapter.sent[0]["proxies"] == {}
    assert adapter.sent[0]["verify"] == network.ca_bundle().path
    monkeypatch.delenv("NO_PROXY")
    monkeypatch.setenv("LDO_PROXY_ADDRESS", "127.0.0.1:3129")
    api.get("/v1.0/me")
    assert adapter.sent[1]["proxies"]["https"] == "http://127.0.0.1:3129"


def test_a_client_given_its_own_network_settings_ignores_the_processs():
    from libre_devops_helpers.core import network
    from libre_devops_helpers.core.network import NetworkSettings

    network.configure(NetworkSettings(proxy="http://process-proxy:8080"))
    try:
        ours = NetworkSettings(proxy="http://team-proxy:3128", no_proxy=(".internal",))
        own, own_adapter, _ = client(lambda request: (200, {}), network_settings=ours)
        shared, shared_adapter, _ = client(lambda request: (200, {}))
        own.get("/v1.0/me")
        shared.get("/v1.0/me")
    finally:
        network.configure(NetworkSettings())
    assert own_adapter.sent[0]["proxies"]["https"] == "http://team-proxy:3128"
    assert shared_adapter.sent[0]["proxies"]["https"] == "http://process-proxy:8080"


def test_a_bundle_the_caller_names_is_used_as_it_is():
    api, adapter, _ = client(lambda request: (200, {}), verify="/etc/corp/bundle.pem")
    api.get("/x")
    assert adapter.sent[0]["verify"] == "/etc/corp/bundle.pem"


def test_a_session_the_client_makes_ignores_requests_own_environment_reading():
    api = ApiClient(BASE, lambda: "tok")
    assert api._session.trust_env is False


def test_a_service_client_closes_the_session_it_was_given_to_own():
    from libre_devops_helpers.core.http import ServiceClient

    closed = []

    class Api:
        def close(self):
            closed.append(True)

    with ServiceClient(Api()) as client:  # a stand-in: only close() is used
        assert closed == []
    assert closed == [True]
    client.close()
    assert closed == [True, True]


@pytest.mark.parametrize(
    ("body", "message"),
    [
        (
            {"errorMessages": ["Issue does not exist", "or is hidden"]},
            "Issue does not exist; or is hidden",
        ),
        (
            {"errors": [{"status": 404, "title": "Not Found", "detail": "no such page"}]},
            "Not Found: no such page",
        ),
        ({"errors": {"summary": "required"}}, "summary: required"),
        (
            {"errorMessages": [], "errors": {"assignee": "cannot be assigned", "odd": 7}},
            "assignee: cannot be assigned",
        ),
        (
            {"errorMessages": ["No"], "errors": {"reason": "Reason is required."}},
            "No; reason: Reason is required.",
        ),
        ({"errorMessages": [], "errors": {}}, "Not Found"),
        ({"errorMessages": [7], "errors": []}, "Not Found"),
    ],
    ids=[
        "jira",
        "confluence",
        "a field",
        "a field and nothing else",
        "a message and a field",
        "nothing said",
        "nothing readable",
    ],
)
def test_atlassians_error_bodies_are_read(body, message):
    api, _, _ = client(lambda request: (404, body))
    with pytest.raises(ApiError) as caught:
        api.get("/x")
    assert message in str(caught.value)


def test_a_bare_json_array_is_read_as_a_list():
    api, adapter, _ = client(lambda request: (200, [{"accountId": "acc1"}, "odd"]))
    assert api.get_list("/people", params={"query": "ana b"}) == [{"accountId": "acc1"}, "odd"]
    assert adapter.requests[0].url.endswith("/people?query=ana%20b")
    assert adapter.requests[0].method == "GET"


def test_a_list_that_is_not_one_is_an_error():
    api, _, _ = client(lambda request: (200, {"values": []}))
    with pytest.raises(ApiError, match="did not return a JSON array"):
        api.get_list("/people")
    text, _, _ = client(lambda request: (200, Text("not json")))
    with pytest.raises(ApiError, match="did not return JSON") as caught:
        text.get_list("/people")
    assert caught.value.status == 200
    refused, _, _ = client(lambda request: (404, {"errorMessages": ["No project"]}))
    with pytest.raises(ApiError, match="No project"):
        refused.get_list("/people")


def test_a_hint_can_go_by_status_for_errors_with_no_code():
    api, _, _ = client(
        lambda request: (401, {"errorMessages": ["no"]}), error_hints={"HTTP 401": "check it"}
    )
    with pytest.raises(ApiError) as caught:
        api.get("/x")
    assert caught.value.hint == "check it"


def test_a_kusto_error_gives_its_innermost_reason():
    # The Kusto emulator's shape: the outer errors only say the request was refused.
    inner = {
        "code": "SEM0100",
        "message": "'where' operator: Failed to resolve column 'y'",
        "@message": "Semantic error: SEM0100: 'where' operator: Failed to resolve column 'y'",
    }
    body = {
        "error": {
            "code": "General_BadRequest",
            "message": "Request is invalid and cannot be executed.",
            "innererror": inner,
        }
    }
    api, _, _ = client(lambda request: (400, body))
    with pytest.raises(ApiError) as caught:
        api.get("/x")
    assert caught.value.code == "SEM0100"
    assert str(caught.value) == (
        "API: HTTP 400 SEM0100: 'where' operator: Failed to resolve column 'y'"
    )


def test_a_kusto_syntax_error_says_where_it_is():
    inner = {
        "code": "SYN0002",
        "message": "Query operator expected.",
        "@message": "Syntax error: SYN0002: Query operator expected. [line:position=2:3]",
    }
    body = {"error": {"code": "General_BadRequest", "message": "x", "innererror": inner}}
    api, _, _ = client(lambda request: (400, body))
    with pytest.raises(ApiError) as caught:
        api.get("/x")
    assert str(caught.value).endswith("SYN0002: Query operator expected. (line 2, position 3)")


def test_log_analytics_nested_errors_give_the_deepest_reason():
    body = {
        "error": {
            "code": "BadArgumentError",
            "message": "The request had some invalid properties",
            "innererror": {
                "code": "SemanticError",
                "message": "A semantic error occurred.",
                "innererror": {"code": "SEM0100", "message": "Failed to resolve 'y'"},
            },
        }
    }
    api, _, _ = client(lambda request: (400, body))
    with pytest.raises(ApiError) as caught:
        api.get("/x")
    assert str(caught.value) == "API: HTTP 400 SEM0100: Failed to resolve 'y'"


@pytest.mark.parametrize(
    ("inner", "hint"),
    [
        ("ForbiddenByFirewall", "firewall does not allow"),
        ("ForbiddenByRbac", "lacks the permission"),
    ],
)
def test_a_key_vaults_firewall_is_not_taken_for_a_missing_permission(inner, hint):
    # Key Vault gives the reason in a nested code alone, with no message beside it.
    body = {"error": {"code": "Forbidden", "message": "Refused.", "innererror": {"code": inner}}}
    api, _, _ = client(lambda request: (403, body))
    with pytest.raises(ApiError) as caught:
        api.get("/secrets")
    assert hint in (caught.value.hint or "")
    assert str(caught.value) == f"API: HTTP 403 {inner}: Refused."


@pytest.mark.parametrize(
    ("message", "found"),
    [
        (
            "SYN0002: Query operator expected. (line 2, position 3)",
            ("SYN0002: Query operator expected.", 2, 3),
        ),
        ("SEM0100: f(x) failed (line 10, position 41)", ("SEM0100: f(x) failed", 10, 41)),
        ("SEM0100: Failed to resolve 'FileNme'", None),
        ("SYN0002: (line 2, position 3) is not at the end", None),
    ],
    ids=["syntax", "brackets-before", "no-place", "not-at-the-end"],
)
def test_the_place_a_kusto_error_names_is_read_back_from_its_message(message, found):
    assert kusto_place(message) == found


def test_a_kusto_syntax_errors_place_round_trips_through_the_message():
    code, message, _ = _kusto_fields(
        {
            "innererror": {
                "code": "SYN0002",
                "message": "Query operator expected.",
                "@message": "Syntax error: [line:position=2:3]",
            }
        }
    )
    assert kusto_place(f"{code}: {message}") == ("SYN0002: Query operator expected.", 2, 3)


def signing_client(handler):
    """A client with no token, whose signer records what it was asked to sign."""
    session, adapter = fake_session(handler)
    asked: list[tuple[str, str, dict[str, str], bytes]] = []

    def signer(method, url, headers, body):
        asked.append((method, url, dict(headers), body))
        return {"Authorization": f"Signed {len(asked)}", "X-Signed-At": str(len(asked))}

    sleeps: list[float] = []
    api = ApiClient(BASE, None, session=session, sleep=sleeps.append, signer=signer)
    return api, adapter, asked


def test_a_signer_is_given_the_request_as_it_is_sent_and_its_headers_go_with_it():
    api, adapter, asked = signing_client(lambda request: (200, {"ok": True}))
    sent = api.request(
        "POST", "/things", params={"a": "b c"}, headers={"Content-Type": "text/x"}, content=b"body"
    )
    assert sent == {"ok": True}
    method, url, headers, body = asked[0]
    assert (method, url, body) == ("POST", f"{BASE}/things?a=b%20c", b"body")
    assert headers["Content-Type"] == "text/x"
    assert headers["Accept"] == "application/json"
    assert "Authorization" not in headers
    request = adapter.requests[0]
    assert (request.url, request.body) == (url, b"body")
    assert request.headers["Authorization"] == "Signed 1"
    assert request.headers["X-Signed-At"] == "1"


def test_a_request_with_no_body_is_signed_as_an_empty_one():
    api, _adapter, asked = signing_client(lambda request: (200, {}))
    api.get("/things")
    assert asked[0][3] == b""


def test_each_attempt_is_signed_afresh():
    replies = iter([(503, {}), (200, {"ok": True})])
    api, adapter, asked = signing_client(lambda request: next(replies))
    assert api.get("/things") == {"ok": True}
    assert len(asked) == 2
    assert [request.headers["Authorization"] for request in adapter.requests] == [
        "Signed 1",
        "Signed 2",
    ]


def test_a_signed_request_gives_its_body_as_the_bytes_that_are_signed():
    api, adapter, asked = signing_client(lambda request: (200, {}))
    with pytest.raises(ValueError, match="as content"):
        api.post("/things", {"a": 1})
    with pytest.raises(ValueError, match="as content"):
        api.request("POST", "/things", form={"a": "1"})
    assert (adapter.requests, asked) == ([], [])


@pytest.mark.parametrize(
    ("body", "headers", "expected"),
    [
        (
            {
                "Error": {"Code": "AccessDenied", "Message": "Not allowed.", "Type": "Sender"},
                "RequestId": "r-1",
            },
            {},
            ("AccessDenied", "Not allowed.", "r-1"),
        ),
        (
            {
                "__type": "com.amazon.coral.service#UnrecognizedClientException",
                "message": "Bad token.",
            },
            {"x-amzn-RequestId": "r-2"},
            ("UnrecognizedClientException", "Bad token.", "r-2"),
        ),
        (
            {"__type": "ThrottlingException", "Message": "Slow down."},
            {},
            ("ThrottlingException", "Slow down.", None),
        ),
        ({"Error": {"Code": 7}, "RequestId": 9}, {}, (None, None, None)),
        ({"__type": "Odd"}, {}, ("Odd", None, None)),
    ],
    ids=["form-api", "json-api", "capital-message", "wrong-types", "no-message"],
)
def test_an_aws_error_is_read_in_either_of_its_shapes(body, headers, expected):
    api, _, _ = client(lambda request: (400, body, headers))
    with pytest.raises(ApiError) as caught:
        api.get("/x")
    error = caught.value
    code, message, request_id = expected
    assert (error.code, error.request_id) == (code, request_id)
    if message:
        assert message.rstrip(".") in str(error)


@pytest.mark.parametrize(
    ("kind", "body", "said"),
    [
        ("ValidationException", {"message": "MaxResults is too big."}, "MaxResults is too big"),
        # Some APIs add the error's namespace after a colon.
        ("ValidationException:http://example.test/coral/", {"Message": "Too big."}, "Too big"),
        ("ValidationException", {"message": 7}, "Bad Request"),
        ("ValidationException", ["not", "an", "object"], "Bad Request"),
    ],
    ids=["message", "namespace", "no-reason", "not-an-object"],
)
def test_an_aws_error_named_in_a_header_takes_its_reason_from_the_body(kind, body, said):
    headers = {"x-amzn-ErrorType": kind, "x-amzn-RequestId": "r-3"}
    api, _, _ = client(lambda request: (400, body, headers))
    with pytest.raises(ApiError) as caught:
        api.get("/x")
    assert (caught.value.code, caught.value.request_id) == ("ValidationException", "r-3")
    assert f"HTTP 400 ValidationException: {said}" in str(caught.value)


def test_a_code_in_the_body_is_kept_over_one_in_a_header():
    headers = {"x-amzn-ErrorType": "Other"}
    api, _, _ = client(lambda request: (400, {"__type": "Mine", "message": "Why."}, headers))
    with pytest.raises(ApiError) as caught:
        api.get("/x")
    assert caught.value.code == "Mine"


def test_googles_error_is_named_by_its_status_and_not_the_number_it_calls_a_code():
    body = {"error": {"code": 403, "message": "Denied.", "status": "PERMISSION_DENIED"}}
    api, _, _ = client(lambda request: (403, body))
    with pytest.raises(ApiError) as caught:
        api.get("/x")
    assert caught.value.code == "PERMISSION_DENIED"
    assert "HTTP 403 PERMISSION_DENIED: Denied" in str(caught.value)


def test_an_error_whose_code_and_status_are_both_numbers_has_no_code():
    api, _, _ = client(lambda request: (400, {"error": {"code": 400, "status": 400}}))
    with pytest.raises(ApiError) as caught:
        api.get("/x")
    assert caught.value.code is None
