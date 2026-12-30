import pytest

from fakes.gcp import TOKEN, refused
from fakes.http import fake_session
from libre_devops_helpers.core.errors import ApiError
from libre_devops_helpers.gcp.clients import ERROR_HINTS, GcpServiceClient
from libre_devops_helpers.gcp.process import SIGN_IN_HINT


class Things(GcpServiceClient):
    BASE_URL = "https://things.googleapis.com"
    API_NAME = "Google Things"


def client(handler, token=lambda: TOKEN):
    session, adapter = fake_session(handler)
    return Things.create(token, session=session), adapter


def test_each_request_carries_the_token_in_a_header_and_nowhere_else():
    things, adapter = client(lambda request: (200, {"things": [{"id": "a"}]}))
    with things:
        assert things.listed("/v1/things", "things", {"filter": "x"}) == [{"id": "a"}]
    request = adapter.requests[0]
    assert request.url == "https://things.googleapis.com/v1/things?filter=x"
    assert request.headers["Authorization"] == f"Bearer {TOKEN}"
    assert TOKEN not in request.url


def test_a_list_that_comes_in_pages_is_read_to_its_end():
    pages = {
        None: {"things": [{"id": "a"}, {"id": "b"}], "nextPageToken": "p2"},
        "p2": {"things": [{"id": "c"}], "nextPageToken": ""},
    }

    def handler(request):
        asked = request.url.partition("pageToken=")[2] or None
        return (200, pages[asked])

    things, adapter = client(handler)
    assert [item["id"] for item in things.listed("/v1/things", "things")] == ["a", "b", "c"]
    assert [request.url.partition("?")[2] for request in adapter.requests] == ["", "pageToken=p2"]


def test_a_reply_with_nothing_listed_is_an_empty_list():
    things, _adapter = client(lambda request: (200, {}))
    assert things.listed("/v1/things", "things") == []


@pytest.mark.parametrize(
    ("status", "name", "hint"),
    [
        (401, "UNAUTHENTICATED", SIGN_IN_HINT),
        (403, "PERMISSION_DENIED", ERROR_HINTS["PERMISSION_DENIED"]),
    ],
)
def test_googles_error_status_says_more_than_the_http_status(status, name, hint):
    things, _adapter = client(lambda request: refused(status, name, "No."))
    with pytest.raises(ApiError, match=f"Google Things: HTTP {status} {name}: No") as caught:
        things.listed("/v1/things", "things")
    assert caught.value.code == name
    assert caught.value.hint == hint


def test_a_token_that_is_refused_is_dropped_and_asked_for_once_more():
    given = iter(["stale", TOKEN])

    class Held:
        refreshed = 0

        def __call__(self) -> str:
            return next(given)

        def refresh(self) -> None:
            self.refreshed += 1

    def handler(request):
        if request.headers["Authorization"] != f"Bearer {TOKEN}":
            return refused(401, "UNAUTHENTICATED", "Expired.")
        return (200, {"things": []})

    held = Held()
    things, adapter = client(handler, token=held)
    assert things.listed("/v1/things", "things") == []
    assert (held.refreshed, len(adapter.requests)) == (1, 2)
