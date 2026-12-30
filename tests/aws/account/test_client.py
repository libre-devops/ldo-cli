import pytest

from fakes.aws import ENV, REGION, REGIONS, USABLE, FakeAccount, refusal
from fakes.http import fake_session, json_body
from libre_devops_helpers.aws.account import PAGE, REQUIREMENTS, AccountClient
from libre_devops_helpers.aws.clients import ERROR_HINTS
from libre_devops_helpers.aws.credentials import EnvironmentCredentials
from libre_devops_helpers.core.errors import ApiError, ConfigError


def client(handler, region=REGION):
    session, adapter = fake_session(handler)
    return AccountClient.create(EnvironmentCredentials(ENV), region, session=session), adapter


def test_every_region_is_listed_with_where_the_account_stands():
    account, adapter = client(FakeAccount())
    found = account.regions()
    assert {region.name: region.status for region in found} == REGIONS
    assert [region.name for region in found if region.enabled] == USABLE
    request = adapter.requests[0]
    # One address for the whole partition, whichever region the profile names.
    assert request.url == "https://account.us-east-1.amazonaws.com/listRegions"
    assert json_body(request) == {"MaxResults": PAGE}
    assert "/us-east-1/account/aws4_request" in request.headers["Authorization"]


def test_regions_that_come_in_pages_are_all_read():
    account, adapter = client(FakeAccount(page=4))
    assert [region.name for region in account.regions()] == list(REGIONS)
    assert [json_body(request).get("NextToken") for request in adapter.requests] == [None, "4"]


def test_govcloud_has_no_account_api_and_says_so_before_any_call():
    with pytest.raises(ConfigError, match="no account API in the aws-us-gov partition") as caught:
        client(FakeAccount(), region="us-gov-west-1")
    assert caught.value.hint == "name the region to use with --region"


def test_an_identity_that_may_not_list_regions_is_told_why():
    account, _adapter = client(lambda request: refusal("AccessDeniedException", "no", 403))
    with pytest.raises(ApiError, match="AWS Account Management in us-east-1: HTTP 403") as caught:
        account.regions()
    assert caught.value.hint == ERROR_HINTS["AccessDeniedException"]


def test_it_needs_one_permission():
    assert REQUIREMENTS == ("account:ListRegions",)
