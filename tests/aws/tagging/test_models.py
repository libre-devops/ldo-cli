from fakes.aws import ACCOUNT, BUCKET_ARN, DEPLOY_ROLE_ARN, FUNCTION_ARN, REGION, tagged
from libre_devops_helpers.aws.tagging import TaggedResource


def test_a_resource_is_read_with_its_tags_and_the_parts_of_its_arn():
    found = TaggedResource.from_json(tagged(FUNCTION_ARN, environment="dev", application="keys"))
    assert found == TaggedResource(
        arn=FUNCTION_ARN,
        tags={"environment": "dev", "application": "keys"},
        service="lambda",
        region=REGION,
        account_id=ACCOUNT,
        kind="function",
        name="rotate-keys",
    )
    assert list(found.tags) == ["environment", "application"]


def test_a_resource_whose_arn_is_its_name_alone_has_no_kind():
    bucket = TaggedResource.from_json(tagged(BUCKET_ARN))
    assert (bucket.service, bucket.kind, bucket.name) == ("s3", "", "example-logs")
    assert (bucket.region, bucket.account_id, bucket.tags) == ("", "", {})


def test_a_resource_with_no_region_keeps_its_path_in_its_name():
    role = TaggedResource.from_json(tagged(DEPLOY_ROLE_ARN))
    assert (role.service, role.region, role.kind, role.name) == ("iam", "", "role", "deploy")


def test_something_that_is_not_an_arn_is_kept_as_it_was_given():
    found = TaggedResource.from_json({"ResourceARN": "not-an-arn", "Tags": None})
    assert found == TaggedResource("not-an-arn", {})
    assert TaggedResource.from_json({}) == TaggedResource("", {})
