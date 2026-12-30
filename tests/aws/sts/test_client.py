from fakes.aws import ENV, REGION, ROLE_ARN, FakeAccount
from fakes.http import fake_session, form_body
from libre_devops_helpers.aws.credentials import EnvironmentCredentials
from libre_devops_helpers.aws.sts import API_VERSION, REQUIREMENTS, StsClient


def test_the_caller_is_asked_of_sts_in_the_region():
    account = FakeAccount()
    session, adapter = fake_session(account)
    with StsClient.create(EnvironmentCredentials(ENV), REGION, session=session) as sts:
        found = sts.caller_identity()
    assert (found.arn, found.kind, found.session) == (ROLE_ARN, "assumed-role", "ana@example.com")
    request = adapter.requests[0]
    assert request.url == f"https://sts.{REGION}.amazonaws.com/"
    assert form_body(request) == {"Action": "GetCallerIdentity", "Version": API_VERSION}
    assert f"/{REGION}/sts/aws4_request" in request.headers["Authorization"]


def test_it_needs_no_permission():
    assert REQUIREMENTS == ()
