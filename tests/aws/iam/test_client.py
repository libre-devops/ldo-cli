import pytest

from fakes.aws import (
    ENV,
    GITHUB,
    GITHUB_ARN,
    IAM_SCOPE,
    REGION,
    ROOT_ARN,
    TERRAFORM_ARN,
    FakeAccount,
    error_reply,
    iam_reply,
)
from fakes.http import fake_session, form_body
from libre_devops_helpers.aws.credentials import EnvironmentCredentials
from libre_devops_helpers.aws.iam import (
    API_VERSION,
    REQUIREMENTS,
    IamClient,
    require_path,
    require_provider_arn,
)
from libre_devops_helpers.core.errors import ApiError, InputError, NotFoundError


def client(handler=None, region=REGION):
    session, adapter = fake_session(handler or FakeAccount())
    return IamClient.create(EnvironmentCredentials(ENV), region, session=session), adapter


def test_roles_are_asked_of_iams_one_address_whatever_the_region():
    iam, adapter = client(region="ap-southeast-2")
    with iam:
        found = iam.roles()
    assert [item.name for item in found] == [
        "deploy",
        "anyone-from-github",
        "AWSServiceRoleForSupport",
        "audit",
        "old-pipeline",
    ]
    request = adapter.requests[0]
    assert request.url == "https://iam.amazonaws.com/"
    assert IAM_SCOPE in request.headers["Authorization"]
    assert form_body(request) == {
        "Action": "ListRoles",
        "Version": API_VERSION,
        "MaxItems": "1000",
        "PathPrefix": "/",
    }


def test_the_other_partitions_have_an_iam_of_their_own():
    seen = []

    def answer(request):
        seen.append((request.url, request.headers["Authorization"]))
        return (200, iam_reply("ListRoles", {"Roles": [], "IsTruncated": False}))

    for region in ("cn-northwest-1", "us-gov-east-1"):
        iam, _adapter = client(answer, region)
        assert iam.roles() == []
    assert seen[0][0] == "https://iam.cn-north-1.amazonaws.com.cn/"
    assert "/cn-north-1/iam/aws4_request" in seen[0][1]
    assert seen[1][0] == "https://iam.us-gov.amazonaws.com/"
    assert "/us-gov-west-1/iam/aws4_request" in seen[1][1]


def test_roles_under_a_path_are_asked_for_by_it():
    iam, adapter = client()
    assert [item.name for item in iam.roles("/people/")] == ["audit"]
    assert form_body(adapter.requests[0])["PathPrefix"] == "/people/"


def test_roles_are_read_a_page_at_a_time_until_there_are_no_more():
    iam, adapter = client(FakeAccount(page=2))
    assert len(iam.roles()) == 5
    assert [form_body(item).get("Marker") for item in adapter.requests] == [None, "2", "4"]


def test_a_truncated_reply_with_no_marker_ends_the_reading():
    def answer(request):
        return (200, iam_reply("ListRoles", {"Roles": [{"RoleName": "a"}], "IsTruncated": True}))

    iam, adapter = client(answer)
    assert [item.name for item in iam.roles()] == ["a"]
    assert len(adapter.requests) == 1


def test_each_oidc_provider_is_asked_for_by_its_arn():
    iam, adapter = client()
    found = iam.oidc_providers()
    assert [item.arn for item in found] == [GITHUB_ARN, TERRAFORM_ARN]
    assert (found[0].issuer, found[0].client_ids) == (GITHUB, ("sts.amazonaws.com",))
    assert found[0].tags == {"managed_by": "terraform"}
    asked = [form_body(item) for item in adapter.requests]
    assert [item["Action"] for item in asked] == [
        "ListOpenIDConnectProviders",
        "GetOpenIDConnectProvider",
        "GetOpenIDConnectProvider",
    ]
    assert asked[1]["OpenIDConnectProviderArn"] == GITHUB_ARN


def test_an_account_with_no_providers_has_none():
    iam, adapter = client(FakeAccount(providers={}))
    assert iam.oidc_providers() == []
    assert len(adapter.requests) == 1


def test_a_listing_with_no_arn_in_it_is_passed_over():
    def answer(request):
        listed = {"OpenIDConnectProviderList": [{}, "odd", {"Arn": ""}]}
        return (200, iam_reply("ListOpenIDConnectProviders", listed))

    iam, adapter = client(answer)
    assert iam.oidc_providers() == []
    assert len(adapter.requests) == 1


def test_a_provider_the_account_has_not_got_is_not_found():
    iam, _adapter = client(FakeAccount(providers={}))
    with pytest.raises(NotFoundError, match="the account has no OIDC provider") as caught:
        iam.oidc_provider(GITHUB_ARN)
    assert GITHUB_ARN in str(caught.value)
    assert "list the ones it has" in caught.value.hint


def test_any_other_refusal_of_a_provider_is_the_apis_own():
    def answer(request):
        return (403, error_reply("AccessDenied", "not authorized"))

    iam, _adapter = client(answer)
    with pytest.raises(ApiError, match="HTTP 403"):
        iam.oidc_provider(GITHUB_ARN)


def test_a_refusal_names_iam_and_says_what_stands_in_the_way():
    def answer(request):
        return (403, error_reply("AccessDenied", "not authorized to perform: iam:ListRoles"))

    iam, _adapter = client(answer)
    with pytest.raises(ApiError, match="AWS IAM in us-east-1") as caught:
        iam.roles()
    assert "policies do not allow this call" in caught.value.hint


@pytest.mark.parametrize("path", ["/", "/deploy/", " /ci/github/ ", "/a+b=c,d.e@f-g_h/"])
def test_a_path_starts_with_a_slash(path):
    assert require_path(path) == path.strip()


@pytest.mark.parametrize(
    "path",
    ["", "deploy/", "/has space/", "/de\nploy/", "/caf\u00e9/", "/" + "a" * 512],
    ids=["empty", "no-slash", "space", "line-break", "accent", "too-long"],
)
def test_anything_else_is_not_a_path_and_nothing_is_asked(path):
    iam, adapter = client()
    with pytest.raises(InputError, match="is not an IAM path") as caught:
        iam.roles(path)
    assert "/deploy/" in caught.value.hint
    assert adapter.requests == []


def test_a_provider_is_named_by_the_arn_of_one():
    assert require_provider_arn(f" {GITHUB_ARN} ") == GITHUB_ARN


@pytest.mark.parametrize(
    "arn",
    [
        ROOT_ARN,
        "arn:aws:iam::123456789012:saml-provider/okta",
        "arn:aws:iam::123456789012:oidc-provider",
        "arn:aws:sts::123456789012:oidc-provider/gitlab.com",
        "gitlab.com",
    ],
    ids=["root", "saml", "bare", "sts", "issuer"],
)
def test_anything_else_is_not_a_provider_and_nothing_is_asked(arn):
    iam, adapter = client()
    with pytest.raises(InputError):
        iam.oidc_provider(arn)
    assert adapter.requests == []


def test_it_needs_three_reading_permissions():
    assert REQUIREMENTS == (
        "iam:ListRoles",
        "iam:ListOpenIDConnectProviders",
        "iam:GetOpenIDConnectProvider",
    )
