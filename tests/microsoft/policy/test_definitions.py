import json

import pytest

from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.microsoft.policy import definitions

RULE = {
    "if": {"field": "type", "equals": "Microsoft.Storage/storageAccounts"},
    "then": {"effect": "audit"},
}
EFFECT = {"type": "String", "allowedValues": ["Audit", "Deny"], "defaultValue": "Audit"}


def write(tmp_path, name, content):
    path = tmp_path / name
    path.write_text(content if isinstance(content, str) else json.dumps(content, indent=2), "utf-8")
    return path


def test_a_portal_export_gives_its_name_mode_parameters_and_rule(tmp_path):
    export = {
        "id": "/providers/Microsoft.Authorization/policyDefinitions/abc",
        "name": "abc",
        "properties": {
            "displayName": "Audit storage",
            "mode": "all",
            "parameters": {"effect": EFFECT},
            "policyRule": RULE,
        },
    }
    found = definitions.load(write(tmp_path, "export.json", export))
    assert (found.name, found.mode, found.display_name, found.id) == (
        "abc",
        "All",
        "Audit storage",
        "/providers/Microsoft.Authorization/policyDefinitions/abc",
    )
    assert found.parameters == {"effect": EFFECT}
    assert found.rule == RULE
    assert found.where(("if",)).endswith("export.json:18:13")


def test_properties_alone_are_named_by_their_file(tmp_path):
    found = definitions.load(
        write(tmp_path, "my-rule.json", {"mode": "Indexed", "policyRule": RULE})
    )
    assert (found.name, found.mode, found.mode_given) == ("my-rule", "Indexed", True)


def test_a_rule_alone_is_indexed_as_azure_reads_a_null_mode(tmp_path):
    found = definitions.load(
        write(tmp_path, "rule.yaml", "if:\n  field: type\n  equals: x\nthen:\n  effect: audit\n")
    )
    assert (found.mode, found.mode_given) == ("Indexed", False)
    assert found.where(("if", "equals")).endswith("rule.yaml:3:11")
    assert found.where(("nowhere",)).endswith("rule.yaml:1:1")


def test_where_without_a_file_is_the_source():
    found = definitions.from_document({"policyRule": RULE}, source="pasted")
    assert found.where(("if",)) == "pasted"


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ([], "is not a JSON object"),
        ({"displayName": "x"}, "holds no policy rule"),
        ({"policyRule": {"if": {}}}, "needs an if and a then"),
        (
            {"mode": "Microsoft.Kubernetes.Data", "policyRule": RULE},
            "evaluated by its resource provider",
        ),
        ({"parameters": [], "policyRule": RULE}, "parameters is not an object"),
        ({"parameters": {"a": 1}, "policyRule": RULE}, "parameter a is not an object"),
    ],
)
def test_what_is_not_a_definition_is_refused(document, message):
    with pytest.raises(InputError, match=message):
        definitions.from_document(document, source="d.json")


@pytest.mark.parametrize(
    ("text", "name", "message"),
    [
        ('{"policyRule": ', "broken.json", "broken.json"),
        ("if: [", "broken.yaml", "broken.yaml"),
        ("[1, ", "noext", "noext"),
    ],
)
def test_text_that_cannot_be_read_says_which_file(tmp_path, text, name, message):
    with pytest.raises(InputError, match=message):
        definitions.load(write(tmp_path, name, text))


def test_yaml_is_read_when_it_is_not_json():
    document, places = definitions.read_document("a: 1\n", "stdin")
    assert document == {"a": 1}
    assert places is not None
    assert places(("a",)) == (1, 4)


def test_parameters_take_given_values_then_defaults():
    found = definitions.from_document(
        {"parameters": {"effect": EFFECT, "Tags": {"type": "Array"}}, "policyRule": RULE}
    )
    assert definitions.resolve_parameters(found, {"tags": ["a"]}) == {
        "effect": "Audit",
        "Tags": ["a"],
    }


@pytest.mark.parametrize(
    ("given", "message"),
    [
        ({"tags": []}, "needs a value for count, which has no default"),
        ({"count": 1, "other": 1}, "has no parameter other"),
        ({"count": "one"}, "parameter count is a Integer, not 'one'"),
        ({"count": 1, "effect": "audit"}, '"audit" is not an allowed value of effect'),
        ({"count": 1, "zones": ["1", "4"]}, '^d: "4" is not an allowed value of zones'),
        ({"count": 1, "zones": ["4", "1", "5"]}, '^d: "4", "5" are not allowed values of zones'),
    ],
)
def test_parameter_values_are_checked_as_azure_checks_an_assignment(given, message):
    found = definitions.from_document(
        {
            "name": "d",
            "parameters": {
                "effect": EFFECT,
                "count": {"type": "Integer"},
                "tags": {"type": "Array", "defaultValue": []},
                "zones": {"type": "Array", "allowedValues": ["1", "2", "3"], "defaultValue": []},
            },
            "policyRule": RULE,
        }
    )
    with pytest.raises(InputError, match=message):
        definitions.resolve_parameters(found, given)


@pytest.mark.parametrize("value", [[], ["2"], ["3", "1"], ["1", "2", "3"]])
def test_a_list_may_hold_any_of_its_allowed_values(value):
    zones = {"type": "Array", "allowedValues": ["1", "2", "3"], "defaultValue": value}
    found = definitions.from_document({"parameters": {"zones": zones}, "policyRule": RULE})
    assert definitions.resolve_parameters(found, {}) == {"zones": value}
    assert definitions.resolve_parameters(found, {"zones": value}) == {"zones": value}


def test_an_empty_list_of_allowed_values_limits_nothing():
    member = {"type": "String", "allowedValues": [], "defaultValue": "Administrator"}
    found = definitions.from_document({"parameters": {"member": member}, "policyRule": RULE})
    assert definitions.resolve_parameters(found, {}) == {"member": "Administrator"}
    assert definitions.resolve_parameters(found, {"member": "ana"}) == {"member": "ana"}


def test_allowed_values_that_are_lists_are_each_a_whole_value():
    pairs = {"type": "Array", "allowedValues": [["1", "2"], ["2", "3"]]}
    found = definitions.from_document({"parameters": {"pairs": pairs}, "policyRule": RULE})
    assert definitions.resolve_parameters(found, {"pairs": ["2", "3"]}) == {"pairs": ["2", "3"]}
    with pytest.raises(InputError, match='"1", "3" are not allowed values of pairs'):
        definitions.resolve_parameters(found, {"pairs": ["1", "3"]})


def test_values_from_the_command_line_read_as_json_unless_text_is_wanted():
    assert definitions.parameter_value('["a", "b"]', {"type": "Array"}) == ["a", "b"]
    assert definitions.parameter_value("3", None) == 3
    assert definitions.parameter_value("3", {"type": "String"}) == "3"
    assert definitions.parameter_value("Deny", {}) == "Deny"


def test_parameter_files_in_every_shape():
    assert definitions.given_parameters({"a": 1}, "p.json") == {"a": 1}
    assert definitions.given_parameters({"parameters": {"a": {"value": 2}}}, "p.json") == {"a": 2}
    assert definitions.given_parameters({"a": {"value": 3, "other": 1}}, "p.json") == {
        "a": {"value": 3, "other": 1}
    }
    with pytest.raises(InputError, match="an object of names and values"):
        definitions.given_parameters([1], "p.json")
