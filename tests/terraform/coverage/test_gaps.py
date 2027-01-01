import json

from fakes.terraform import COVERAGE
from libre_devops_helpers.terraform.coverage import (
    DEPRECATED,
    LEFT_OUT,
    MISSING,
    NO_TIMEOUTS,
    UNKNOWN,
    Gap,
    gaps,
)
from libre_devops_helpers.terraform.reader import read

BUCKET = COVERAGE["schema"]["provider_schemas"]["registry.terraform.io/hashicorp/example"][
    "resource_schemas"
]["example_bucket"]["block"]


def found(text, block=BUCKET, prefix=""):
    (resource,) = read(f'resource "example_bucket" "this" {{\n{text}\n}}\n').blocks
    return [(gap.kind, gap.path) for gap in gaps(block, resource, prefix)]


def test_arguments_come_in_name_order_then_the_blocks_each_with_what_is_inside_it():
    assert found('name = "a"\nlogging {\n}\nversioning {\n}') == [
        (LEFT_OUT, "acl"),
        (MISSING, "region"),
        (MISSING, "rule"),
        (MISSING, "tags"),
        (LEFT_OUT, "grant"),
        (MISSING, "lifecycle_rule"),
        (MISSING, "logging.prefix"),
        (MISSING, "logging.target"),
        (NO_TIMEOUTS, "timeouts"),
        (MISSING, "versioning.enabled"),
        (MISSING, "versioning.mfa_delete"),
    ]


def test_a_required_argument_left_out_is_missing_too():
    assert (MISSING, "name") in found("region = var.region")


def test_what_the_provider_does_not_have_comes_after_what_it_has():
    kinds = found('name = "a"\nzebra = 1\napple = 2\nyard {\n}\nbarn {\n}')
    assert [entry for entry in kinds if entry[0] == UNKNOWN] == [
        (UNKNOWN, "apple"),
        (UNKNOWN, "zebra"),
        (UNKNOWN, "barn"),
        (UNKNOWN, "yard"),
    ]
    assert kinds.index((UNKNOWN, "zebra")) < kinds.index((LEFT_OUT, "grant"))
    assert kinds[-1] == (UNKNOWN, "yard")


def test_a_deprecated_block_still_set_is_looked_into():
    assert found('acl = "private"\ngrant {\n  to = "all"\n}')[:1] == [(DEPRECATED, "acl")]
    assert (DEPRECATED, "grant") in found("grant {\n}")
    assert (MISSING, "grant.to") in found("grant {\n}")
    assert (MISSING, "grant.to") not in found('grant {\n  to = "all"\n}')


def test_the_arguments_of_timeouts_are_the_modules_own_choice():
    inside = [entry for entry in found("timeouts {\n  update = 1\n}") if "timeouts" in entry[1]]
    assert inside == []


def test_a_dynamic_block_without_its_name_is_not_a_block_the_provider_has():
    assert (UNKNOWN, "dynamic") in found("dynamic {\n  for_each = []\n}")


def test_a_path_starts_with_the_prefix_given():
    assert found('name = "a"', prefix="outer.")[1] == (MISSING, "outer.region")


def test_a_schema_with_no_arguments_or_blocks_finds_only_what_is_set():
    assert found("name = 1\nlogging {\n}", block={}) == [(UNKNOWN, "name"), (UNKNOWN, "logging")]
    assert found("", block={"attributes": {"arn": {"computed": True}}}) == []
    assert found("arn = 1", block={"attributes": {"arn": {"computed": True}}}) == []


def test_a_gap_is_its_kind_and_its_path():
    assert Gap(MISSING, "logging.prefix") == Gap("missing", "logging.prefix")
    assert json.dumps([NO_TIMEOUTS, LEFT_OUT, DEPRECATED]) == (
        '["no_timeouts", "left_out", "deprecated"]'
    )
