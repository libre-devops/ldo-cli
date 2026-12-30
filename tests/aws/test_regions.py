import pytest

from libre_devops_helpers.aws.regions import (
    DEFAULT_REGION,
    endpoint,
    home_region,
    partition,
    region_from_env,
    require_region,
)
from libre_devops_helpers.core.errors import InputError


@pytest.mark.parametrize("name", ["eu-west-2", "us-east-1", "ap-southeast-4", "us-gov-west-1"])
def test_a_region_name_is_taken(name):
    assert require_region(f" {name.upper()}\n") == name


@pytest.mark.parametrize(
    "name", ["", "europe", "eu-west", "eu_west_2", "eu-west-2.evil.example", "eu-west-2\nx", "-x"]
)
def test_anything_else_is_refused_before_it_reaches_a_hostname(name):
    with pytest.raises(InputError, match="is not an AWS region") as caught:
        require_region(name)
    assert "eu-west-2" in (caught.value.hint or "")


def test_the_environment_names_a_region_as_the_aws_cli_reads_it():
    assert region_from_env({}) is None
    assert region_from_env({"AWS_DEFAULT_REGION": "eu-west-1"}) == "eu-west-1"
    both = {"AWS_REGION": "eu-west-2", "AWS_DEFAULT_REGION": "eu-west-1"}
    assert region_from_env(both) == "eu-west-2"
    assert region_from_env({"AWS_REGION": " ", "AWS_DEFAULT_REGION": "eu-west-1"}) == "eu-west-1"
    with pytest.raises(InputError):
        region_from_env({"AWS_REGION": "nowhere"})


def test_each_partition_has_its_own_domain():
    assert endpoint("sts", "eu-west-2") == "https://sts.eu-west-2.amazonaws.com"
    assert endpoint("sts", "cn-north-1") == "https://sts.cn-north-1.amazonaws.com.cn"
    assert endpoint("sts", "us-gov-west-1") == "https://sts.us-gov-west-1.amazonaws.com"
    assert [partition(name) for name in ("eu-west-2", "cn-north-1", "us-gov-west-1")] == [
        "aws",
        "aws-cn",
        "aws-us-gov",
    ]
    assert partition(DEFAULT_REGION) == "aws"
    with pytest.raises(InputError):
        endpoint("sts", "evil.example/")


@pytest.mark.parametrize(
    ("region", "home"),
    [
        ("eu-west-2", DEFAULT_REGION),
        ("us-east-1", DEFAULT_REGION),
        ("cn-north-1", "cn-northwest-1"),
        ("us-gov-east-1", "us-gov-west-1"),
    ],
)
def test_each_partition_keeps_its_partition_wide_services_in_one_region(region, home):
    assert home_region(region) == home


def test_only_a_region_has_a_home_region():
    with pytest.raises(InputError, match="is not an AWS region"):
        home_region("nowhere")
