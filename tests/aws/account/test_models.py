import pytest

from libre_devops_helpers.aws.account import USABLE, Region


@pytest.mark.parametrize(
    ("status", "enabled"),
    [
        ("ENABLED_BY_DEFAULT", True),
        ("ENABLED", True),
        ("ENABLING", False),
        ("DISABLING", False),
        ("DISABLED", False),
    ],
)
def test_a_region_can_be_used_once_it_is_on(status, enabled):
    region = Region.from_json({"RegionName": "eu-south-2", "RegionOptStatus": status})
    assert (region.name, region.status, region.enabled) == ("eu-south-2", status, enabled)
    assert (status in USABLE) is enabled


def test_a_region_with_nothing_said_of_it_is_not_one_to_use():
    assert Region.from_json({}) == Region("", "")
    assert not Region.from_json({}).enabled
