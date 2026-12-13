import re

import pytest

from fakes.policy import GROUP, NOW, NSG, RULES, STORAGE, TLS, catalogue, storage
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.microsoft.policy.conditions import (
    Conditions,
    Context,
    Step,
    match_pattern,
    same,
)
from libre_devops_helpers.microsoft.policy.expressions import TemplateFailure
from libre_devops_helpers.microsoft.policy.resources import Resource


def check(condition, resource=None, *, parameters=None, trace=None, request=None):
    context = Context(
        Resource.from_json(resource or storage()),
        catalogue(),
        parameters or {},
        NOW,
        request=request or {},
        policy={"definitionId": "d"},
    )
    return Conditions(context, trace=trace, locate=lambda path: f"file.json:{len(path)}:1").test(
        condition, ("if",)
    )


def nsg(*access):
    return {
        "type": NSG,
        "name": "nsg",
        "properties": {"securityRules": [{"properties": {"access": item}} for item in access]},
    }


@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [
        (None, None, True),
        (None, "", False),
        ("A", "a", True),
        (1, "1", True),
        ([1], "1", False),
        (True, 1, False),
        (1, 1.0, True),
        ([1, "A"], [1, "a"], True),
        ({"Key": "A"}, {"key": "a"}, True),
        ({"a": 1}, {"b": 1}, False),
        ([1], {"a": 1}, False),
    ],
)
def test_same_compares_as_equals_does(left, right, expected):
    assert same(left, right) is expected


def test_match_patterns():
    assert match_pattern("a#?.") == "a[0-9][A-Za-z]."


@pytest.mark.parametrize(
    ("condition", "expected"),
    [
        ({"field": "name", "notLike": "x*"}, True),
        ({"field": "tags", "like": "*"}, False),
        ({"field": "name", "notMatch": "st###"}, True),
        ({"field": "tags", "match": "a"}, False),
        ({"field": "name", "notContains": "zz"}, True),
        ({"field": "tags", "contains": "a"}, False),
        ({"value": ["a", "B"], "contains": "b"}, True),
        ({"field": "name", "notIn": ["x"]}, True),
        ({"field": "tags", "notContainsKey": "a"}, True),
        ({"field": TLS, "greater": "a"}, False),
        ({"value": 2, "lessOrEquals": 2}, True),
        ({"value": "b", "greaterOrEquals": "B"}, True),
        ({"field": "name", "exists": True}, True),
        ({"anyOf": [{"field": "name", "equals": "x"}, {"field": "name", "equals": "stapp"}]}, True),
        ({"ALLOF": [{"field": "name", "EQUALS": "stapp"}]}, True),
        ({"not": {"field": "name", "equals": "stapp"}}, False),
    ],
)
def test_operators(condition, expected):
    assert check(condition) is expected


@pytest.mark.parametrize(
    ("condition", "message"),
    [
        ("equals", "a condition is an object, not a string"),
        ({"allOf": {}}, "allOf takes an array of conditions"),
        ({"field": "name", "equal": "x"}, "'equal' is not an operator"),
        ({"field": "name"}, "a condition takes one operator, not 0"),
        ({"field": "name", "equals": "x", "notEquals": "y"}, "takes one operator, not 2"),
        ({"equals": "x"}, "a condition needs field, value or count"),
        ({"field": "[createArray()]", "equals": "x"}, "field names a field, not an array"),
        ({"field": "name", "like": "*a*"}, "like and notLike take one"),
        ({"field": "name", "in": "x"}, "in and notIn take an array"),
        ({"field": "name", "exists": "maybe"}, "exists takes true or false"),
        ({"count": [], "equals": 1}, "count is an object"),
        ({"count": {}, "equals": 1}, "count takes a field or a value"),
        ({"count": {"field": "[createArray()]"}, "equals": 1}, "count.field names an alias"),
        (
            {"count": {"value": [], "name": "a-b"}, "equals": 1},
            "a count's name is letters and digits",
        ),
        ({"value": "[current()]", "equals": 1}, "current() is for the where of a count"),
        ({"value": "[parameters('nope')]", "equals": 1}, "does not declare"),
    ],
)
def test_conditions_azure_refuses(condition, message):
    with pytest.raises(InputError, match=re.escape(message)):
        check(condition)


def test_a_misplaced_condition_is_placed_in_the_file():
    with pytest.raises(InputError, match=r"file.json:3:1 \(if.allOf\[0\]\)"):
        check({"allOf": [{"field": "name"}]})


def test_a_count_of_something_that_is_not_an_array_fails():
    with pytest.raises(TemplateFailure, match="gives a string, not an array"):
        check({"count": {"value": "abc"}, "equals": 1})


def test_ordering_text_with_a_number_fails():
    with pytest.raises(TemplateFailure, match="compares two numbers or two strings"):
        check({"field": "name", "less": 3})


def test_a_trace_records_each_condition_with_its_place():
    trace: list[Step] = []
    check(
        {
            "allOf": [
                {"field": "name", "equals": "stapp"},
                {"value": "[field('name')]", "notEquals": "x"},
            ]
        },
        trace=trace,
    )
    assert [step.shown_path for step in trace] == ["if.allOf[0]", "if.allOf[1]"]
    assert trace[0].condition == "field name equals stapp"
    assert trace[0].value == "stapp"
    assert trace[0].result
    assert trace[1].condition == "value [field('name')] notEquals x"
    assert trace[0].where == "file.json:3:1"


def test_a_trace_numbers_the_members_of_a_count():
    trace: list[Step] = []
    condition = {
        "count": {"field": RULES, "where": {"field": f"{RULES}.access", "equals": "Allow"}},
        "equals": 1,
    }
    assert check(condition, nsg("Allow", "Deny"), trace=trace)
    assert [step.shown_path for step in trace] == [
        "if.count.where (member 1)",
        "if.count.where (member 2)",
        "if",
    ]
    assert trace[-1].condition == f"count of {RULES} equals 1"


def test_current_with_no_name_in_a_nested_count_is_refused():
    inner = {"count": {"value": [1], "where": {"value": "[current()]", "equals": 1}}, "equals": 1}
    with pytest.raises(InputError, match="for a count that is not nested"):
        check({"count": {"value": [1], "where": inner}, "equals": 1})


def test_current_names_a_count_by_its_name_or_alias():
    by_name = {
        "count": {
            "value": ["a"],
            "name": "outer",
            "where": {"value": "[current('OUTER')]", "equals": "a"},
        },
        "equals": 1,
    }
    assert check(by_name)
    by_alias = {
        "count": {
            "field": RULES,
            "where": {"value": f"[current('{RULES}').properties.access]", "equals": "Allow"},
        },
        "equals": 1,
    }
    assert check(by_alias, nsg("Allow"))


def test_current_of_an_alias_outside_its_count_is_refused():
    condition = {
        "count": {
            "value": [1],
            "name": "a",
            "where": {"value": f"[current('{RULES}.access')]", "equals": 1},
        },
        "equals": 1,
    }
    with pytest.raises(InputError, match="names no count it is inside"):
        check(condition, nsg("Allow"))


def test_current_of_a_nested_array_inside_its_count_is_a_list():
    member = {"properties": {"destinationPortRanges": ["22", "80"]}}
    resource = {"type": NSG, "name": "nsg", "properties": {"securityRules": [member]}}
    condition = {
        "count": {
            "field": RULES,
            "where": {
                "value": f"[length(current('{RULES}.destinationPortRanges[*]'))]",
                "equals": 2,
            },
        },
        "equals": 1,
    }
    assert check(condition, resource)


def test_scope_functions_read_the_resource_request_and_assignment():
    assert check({"value": "[resourceGroup().name]", "equals": "rg-app"})
    assert check({"value": "[subscription().id]", "equals": GROUP.split("/resourceGroups")[0]})
    assert check(
        {"value": "[requestContext().apiVersion]", "equals": "2023-01-01"},
        request={"apiVersion": "2023-01-01"},
    )
    assert check({"value": "[policy().definitionId]", "equals": "d"})
    assert check({"value": "[utcNow()]", "equals": "2026-12-01T10:00:00.0000000Z"})


def test_scope_functions_need_an_id():
    bare = {"type": STORAGE, "name": "st"}
    with pytest.raises(InputError, match="resourceGroup"):
        check({"value": "[resourceGroup().name]", "equals": "x"}, bare)
    with pytest.raises(InputError, match="subscription"):
        check({"value": "[subscription().id]", "equals": "x"}, bare)


def test_applicability_takes_conditions_on_other_fields_as_true():
    context = Context(Resource.from_json(storage()), catalogue(), {}, NOW)
    counted = Conditions(context, counted=frozenset({"type"}))
    rule = {
        "allOf": [
            {"field": "type", "equals": STORAGE},
            {"not": {"field": "name", "equals": "stapp"}},
            {"value": 1, "equals": 2},
            {"count": {"value": []}, "equals": 5},
        ]
    }
    assert counted.test(rule, ("if",))
    assert not counted.test({"not": {"field": "type", "equals": STORAGE}}, ("if",))
