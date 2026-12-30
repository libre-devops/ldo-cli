import pytest

from fakes.aws import BUCKET_ARN, ENV, FUNCTION_ARN, REGION, FakeAccount, refusal
from fakes.http import fake_session, json_body
from libre_devops_helpers.aws.credentials import EnvironmentCredentials
from libre_devops_helpers.aws.tagging import (
    PAGE,
    REQUIREMENTS,
    TaggingClient,
    require_resource_type,
    tag_filters,
)
from libre_devops_helpers.core.errors import ApiError, InputError


def client(handler, region=REGION):
    session, adapter = fake_session(handler)
    return TaggingClient.create(EnvironmentCredentials(ENV), region, session=session), adapter


def test_a_regions_tagged_resources_are_listed():
    tagging, adapter = client(FakeAccount())
    assert [resource.arn for resource in tagging.resources()] == [FUNCTION_ARN, BUCKET_ARN]
    request = adapter.requests[0]
    assert request.url == f"https://tagging.{REGION}.amazonaws.com/"
    assert request.headers["X-Amz-Target"] == "ResourceGroupsTaggingAPI_20170126.GetResources"
    assert json_body(request) == {"ResourcesPerPage": PAGE}


def test_resources_that_come_in_pages_are_all_read():
    tagging, adapter = client(FakeAccount(page=1))
    assert [resource.name for resource in tagging.resources()] == ["rotate-keys", "example-logs"]
    assert [json_body(request).get("PaginationToken") for request in adapter.requests] == [
        None,
        "1",
    ]


def test_a_region_with_nothing_tagged_gives_nothing():
    tagging, _adapter = client(FakeAccount(), region="eu-central-1")
    assert tagging.resources() == []


def test_types_and_tags_narrow_what_is_asked_for():
    tagging, adapter = client(FakeAccount())
    found = tagging.resources(["lambda:function", " s3 "], {"environment": ["dev", "tst"]})
    assert [resource.name for resource in found] == ["rotate-keys", "example-logs"]
    assert json_body(adapter.requests[0]) == {
        "ResourcesPerPage": PAGE,
        "ResourceTypeFilters": ["lambda:function", "s3"],
        "TagFilters": [{"Key": "environment", "Values": ["dev", "tst"]}],
    }
    assert [resource.name for resource in tagging.resources(["s3"])] == ["example-logs"]
    assert [resource.name for resource in tagging.resources(tags={"application": []})] == [
        "rotate-keys"
    ]
    assert tagging.resources(tags={"environment": ["prd"]}) == []


@pytest.mark.parametrize("value", ["s3", "ec2:instance", "elasticloadbalancing:loadbalancer/app"])
def test_a_service_or_one_of_its_types_is_a_resource_type(value):
    assert require_resource_type(f" {value} ") == value


@pytest.mark.parametrize("value", ["", "EC2", "ec2:", "ec2 instance", "ec2:in\nstance", "a:b:c"])
def test_anything_else_is_not_a_resource_type(value):
    with pytest.raises(InputError, match="is not an AWS resource type") as caught:
        require_resource_type(value)
    assert "ec2:instance" in caught.value.hint


def test_a_bad_type_is_refused_before_anything_is_asked():
    tagging, adapter = client(FakeAccount())
    with pytest.raises(InputError):
        tagging.resources(["Not A Type"])
    assert adapter.requests == []


def test_tags_are_read_from_what_a_person_types():
    assert tag_filters([]) == {}
    assert tag_filters(["environment=dev", "environment=tst", "environment=dev", "owner"]) == {
        "environment": ["dev", "tst"],
        "owner": [],
    }
    # A value may hold an equals sign of its own, and may be empty.
    assert tag_filters([" note =a=b", "empty="]) == {"note": ["a=b"], "empty": [""]}


@pytest.mark.parametrize("pair", ["", "=dev", "  =dev"])
def test_a_tag_filter_names_its_tag(pair):
    with pytest.raises(InputError, match="names no tag") as caught:
        tag_filters([pair])
    assert caught.value.hint == "give a tag as KEY=VALUE, or KEY for any value"


def test_what_aws_refuses_is_said_with_its_region():
    tagging, _adapter = client(lambda request: refusal("ThrottlingException", "slow down"))
    with pytest.raises(ApiError, match=f"AWS Resource Groups Tagging in {REGION}: HTTP 400"):
        tagging.resources()


def test_it_needs_one_permission():
    assert REQUIREMENTS == ("tag:GetResources",)
