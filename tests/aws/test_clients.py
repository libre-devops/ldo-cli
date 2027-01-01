from datetime import UTC, datetime

import pytest

from fakes.aws import ACCESS_KEY, ENV, REGION, SESSION_TOKEN, error_reply, refusal
from fakes.http import fake_session, form_body, json_body
from libre_devops_helpers.aws.clients import ERROR_HINTS, WORKERS, AwsServiceClient, across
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


class Everywhere(AwsServiceClient):
    SERVICE = "everywhere"
    API_NAME = "AWS Everywhere"
    GLOBAL = True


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
    with pytest.raises(
        ApiError, match=f"AWS Things in {REGION}: HTTP {status} {code}: No"
    ) as caught:
        things.query("ListThings", "2020-01-01")
    assert (caught.value.code, caught.value.hint) == (code, hint)
    assert caught.value.request_id == "99999999-2222-3333-4444-555555555555"


def test_an_error_is_not_signed_again_and_again():
    # A 403 is an answer, not a failure to reach the service: it is not retried.
    things, adapter = client(lambda request: (403, error_reply("AccessDenied", "No.")))
    with pytest.raises(ApiError):
        things.query("ListThings", "2020-01-01")
    assert len(adapter.requests) == 1


def test_an_api_that_names_its_operation_in_a_header_is_sent_json():
    things, adapter = client(lambda request: (200, {"Things": ["a"]}))
    assert things.call("Things_20200101.ListThings", {"Limit": 5}) == {"Things": ["a"]}
    request = adapter.requests[0]
    assert (request.method, request.url) == ("POST", f"https://things.{REGION}.amazonaws.com/")
    assert request.headers["X-Amz-Target"] == "Things_20200101.ListThings"
    assert request.headers["Content-Type"] == "application/x-amz-json-1.1"
    assert request.body == b'{"Limit":5}'
    # The operation is part of what is signed, so it cannot be swapped on the way.
    assert "x-amz-target" in request.headers["Authorization"]


def test_an_api_with_a_path_for_each_operation_is_sent_json_there():
    things, adapter = client(lambda request: (200, {"Things": []}))
    assert things.post("/listThings") == {"Things": []}
    request = adapter.requests[0]
    assert request.url == f"https://things.{REGION}.amazonaws.com/listThings"
    assert request.headers["Content-Type"] == "application/json"
    assert json_body(request) == {}


def test_an_error_named_in_a_header_is_read_and_says_its_region():
    things, _adapter = client(lambda request: refusal("AccessDeniedException", "not allowed", 403))
    with pytest.raises(ApiError) as caught:
        things.post("/listThings")
    assert str(caught.value) == (
        f"AWS Things in {REGION}: HTTP 403 AccessDeniedException: not allowed (request-id r-1)"
    )
    assert caught.value.hint == ERROR_HINTS["AccessDeniedException"]


@pytest.mark.parametrize(
    ("region", "host"),
    [
        (REGION, "everywhere.us-east-1.amazonaws.com"),
        ("cn-north-1", "everywhere.cn-northwest-1.amazonaws.com.cn"),
    ],
)
def test_a_partition_wide_service_is_called_and_signed_for_its_home_region(region, host):
    everywhere, adapter = client(lambda request: (200, {}), kind=Everywhere, region=region)
    everywhere.post("/things")
    request = adapter.requests[0]
    assert request.url == f"https://{host}/things"
    assert f"/{host.split('.')[1]}/everywhere/aws4_request" in request.headers["Authorization"]


def test_regions_are_read_together_and_given_in_their_own_order():
    names = [f"eu-west-{number}" for number in range(1, WORKERS + 5)]
    assert across(names, lambda name: [name, name.upper()]) == [
        item for name in names for item in (name, name.upper())
    ]
    assert across([], lambda name: [name]) == []


def test_the_first_region_to_fail_ends_the_sweep_with_its_own_error():
    def read(name):
        if name == "eu-west-2":
            raise ApiError(f"AWS Things in {name}: HTTP 403")
        return [name]

    with pytest.raises(ApiError, match="in eu-west-2"):
        across(["eu-west-1", "eu-west-2", "eu-west-3"], read)


def test_a_service_with_an_address_of_its_own_is_called_there_and_signed_as_told():
    def answer(request):
        return (200, {"DoResponse": {"DoResult": {"Done": "yes"}}})

    session, adapter = fake_session(answer)
    credentials = EnvironmentCredentials(ENV)
    with Things.at("https://things.example.com", "us-east-1", credentials, session=session) as it:
        assert it.query("Do", "2020-01-01") == {"Done": "yes"}
    request = adapter.requests[0]
    assert request.url == "https://things.example.com/"
    assert "/us-east-1/things/aws4_request" in request.headers["Authorization"]


def test_an_error_from_such_a_service_names_the_region_it_was_signed_for():
    def answer(request):
        return (403, error_reply("AccessDenied", "no"))

    session, _adapter = fake_session(answer)
    credentials = EnvironmentCredentials(ENV)
    it = Things.at("https://things.example.com", "us-east-1", credentials, session=session)
    with pytest.raises(ApiError, match="AWS Things in us-east-1: HTTP 403"):
        it.query("Do", "2020-01-01")
