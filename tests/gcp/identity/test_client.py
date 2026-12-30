import pytest

from fakes.gcp import EMAIL, TOKEN, FakeGoogle
from fakes.http import fake_session
from libre_devops_helpers.core.errors import ApiError
from libre_devops_helpers.gcp.identity import REQUIREMENTS, IdentityClient
from libre_devops_helpers.gcp.process import SIGN_IN_HINT


def test_google_is_asked_who_the_token_is_for_with_the_token_in_a_header():
    session, adapter = fake_session(FakeGoogle())
    with IdentityClient.create(lambda: TOKEN, session=session) as identity:
        assert identity.caller().email == EMAIL
    request = adapter.requests[0]
    assert (request.method, request.url) == ("GET", "https://oauth2.googleapis.com/tokeninfo")
    assert request.headers["Authorization"] == f"Bearer {TOKEN}"
    assert not request.body


def test_a_token_google_does_not_know_says_to_sign_in_again():
    def handler(request):
        return (400, {"error": "invalid_token", "error_description": "Invalid Value"})

    session, _adapter = fake_session(handler)
    identity = IdentityClient.create(lambda: "stale", session=session)
    with pytest.raises(ApiError, match="Google sign-in: HTTP 400 invalid_token") as caught:
        identity.caller()
    assert caught.value.hint == SIGN_IN_HINT


def test_it_needs_no_permission():
    assert REQUIREMENTS == ()
