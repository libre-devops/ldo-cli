from datetime import UTC, datetime

import pytest

from fakes.aws import ACCESS_KEY, ENV, REGION, SESSION_TOKEN, error_reply
from fakes.http import fake_session, form_body
from libre_devops_helpers.aws.clients import ERROR_HINTS, AwsServiceClient
from libre_devops_helpers.aws.credentials import Credentials, EnvironmentCredentials
from libre_devops_helpers.aws.process import SIGN_IN_HINT
from libre_devops_helpers.aws.profiles import Profile
from libre_devops_helpers.aws.signing import sign
from libre_devops_helpers.core.errors import ApiError, InputError

TEMPORARY = {**ENV, "AWS_SESSION_TOKEN": SESSION_TOKEN}


class Things(AwsServiceClient):
    SERVICE = "things"
    API_NAME = "AWS Things"


class Signed(AwsServiceClient):
    SERVICE = "api.things"
    SIGNING_NAME = "things"


def client(handler, kind=Things, environ=TEMPORARY, region=REGION):
    session, adapter = fake_session(handler)
    return kind.create(EnvironmentCredentials(environ), region, session=session), adapter


def test_a_form_api_is_asked_for_json_and_its_result_is_what_comes_back():
    reply = {"ListThingsResponse": {"ListThingsResult": {"Things": ["a"]}, "ResponseMetadata": {}}}
    things, adapter = client(lambda request: (200, reply))
    found = things.query("ListThings", "2020-01-01", {"Marker": "a b/c"})
    assert found == {"Things": ["a"]}
    request = adapter.requests[0]
    assert (request.method, request.url) == ("POST", f"https://things.{REGION}.amazonaws.com/")
    assert form_body(request) == {
        "Action": "ListThings",
        "Version": "2020-01-01",
        "Marker": "a b/c",
    }
    assert b"Marker=a%20b%2Fc" in request.body
    assert request.headers["Accept"] == "application/json"
    assert request.headers["Content-Type"].startswith("application/x-www-form-urlencoded")


def test_a_reply_without_the_result_it_should_hold_is_an_empty_one():
    things, _adapter = client(lambda request: (200, {"Other": 1}))
    assert things.query("ListThings", "2020-01-01") == {}


def test_what_is_sent_is_what_was_signed():
    things, adapter = client(lambda request: (200, {}))
    things.query("ListThings", "2020-01-01")
    request = adapter.requests[0]
    stamp = datetime.strptime(request.headers["X-Amz-Date"], "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
    expected = sign(
        Credentials(ACCESS_KEY, ENV["AWS_SECRET_ACCESS_KEY"], SESSION_TOKEN),
        "things",
        REGION,
        request.method,
        request.url,
        {"Content-Type": request.headers["Content-Type"]},
        request.body,
        now=stamp,
    )
    assert request.headers["Authorization"] == expected["Authorization"]
    assert request.headers["X-Amz-Security-Token"] == SESSION_TOKEN
    assert (
        f"Credential={ACCESS_KEY}/{stamp:%Y%m%d}/{REGION}/things/aws4_request"
        in expected["Authorization"]
    )


def test_keys_that_do_not_expire_send_no_session_token():
    things, adapter = client(lambda request: (200, {}), environ=ENV)
    things.query("ListThings", "2020-01-01")
    assert "X-Amz-Security-Token" not in adapter.requests[0].headers
    assert "x-amz-security-token" not in adapter.requests[0].headers["Authorization"]


def test_a_service_signed_under_another_name_than_its_endpoints():
    things, adapter = client(lambda request: (200, {}), kind=Signed)
    things.query("ListThings", "2020-01-01")
    request = adapter.requests[0]
    assert request.url == f"https://api.things.{REGION}.amazonaws.com/"
    assert f"/{REGION}/things/aws4_request" in request.headers["Authorization"]


def test_a_profile_gives_its_region_and_a_partition_its_own_domain():
    session, adapter = fake_session(lambda request: (200, {}))
    credentials = EnvironmentCredentials(ENV)
    with Things.for_profile(Profile("audit", "cn-north-1"), credentials, session=session) as things:
        things.query("ListThings", "2020-01-01")
    assert adapter.requests[0].url == "https://things.cn-north-1.amazonaws.com.cn/"
    with pytest.raises(InputError, match="is not an AWS region"):
        Things.create(credentials, "evil.example/")


@pytest.mark.parametrize(
    ("status", "code", "hint"),
    [
        (403, "ExpiredToken", SIGN_IN_HINT),
        (403, "AccessDenied", ERROR_HINTS["AccessDenied"]),
        (403, "SignatureDoesNotMatch", ERROR_HINTS["SignatureDoesNotMatch"]),
        (403, "InvalidClientTokenId", ERROR_HINTS["InvalidClientTokenId"]),
    ],
)
def test_an_aws_error_code_says_more_than_its_status(status, code, hint):
    things, _adapter = client(lambda request: (status, error_reply(code, "No.")))
    with pytest.raises(ApiError, match=f"AWS Things: HTTP {status} {code}: No") as caught:
        things.query("ListThings", "2020-01-01")
    assert (caught.value.code, caught.value.hint) == (code, hint)
    assert caught.value.request_id == "99999999-2222-3333-4444-555555555555"


def test_an_error_is_not_signed_again_and_again():
    # A 403 is an answer, not a failure to reach the service: it is not retried.
    things, adapter = client(lambda request: (403, error_reply("AccessDenied", "No.")))
    with pytest.raises(ApiError):
        things.query("ListThings", "2020-01-01")
    assert len(adapter.requests) == 1
