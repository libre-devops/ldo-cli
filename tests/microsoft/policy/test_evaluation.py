import json
import re
from datetime import UTC, datetime

import pytest

from fakes.policy import (
    DIAGNOSTICS,
    GROUP,
    NSG,
    PUBLIC_BLOBS,
    STORAGE,
    TLS,
    definition,
    rule,
    settings,
    storage,
)
from fakes.shared_cases import FOLDER, cases, ids
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.microsoft.policy import aliases, definitions
from libre_devops_helpers.microsoft.policy.evaluation import Settings, evaluate
from libre_devops_helpers.microsoft.policy.resources import Resource

SHARED = cases("policy-eval")
SHARED_FILE = json.loads((FOLDER / "policy-eval.json").read_text("utf-8"))
NOW = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)


def shared_settings(case, found) -> Settings:
    catalogue = aliases.from_json(SHARED_FILE["aliases"])
    now = datetime.fromisoformat(case["now"].replace("Z", "+00:00")) if "now" in case else NOW
    related = [Resource.from_json(item) for item in case.get("related", [])]
    values = definitions.resolve_parameters(found, case.get("parameters", {}))
    return Settings(values, catalogue, now, related)


@pytest.mark.parametrize("case", SHARED, ids=ids(SHARED))
def test_shared_cases(case):
    found = definitions.from_document(case["definition"], name="case")
    result = evaluate(found, Resource.from_json(case["resource"]), shared_settings(case, found))
    assert result.outcome == case["expect"], result.reason
    if "resource_after" in case:
        assert result.resource_after == case["resource_after"]


def outcome(found, resource, given=None, **options):
    return evaluate(found, Resource.from_json(resource), settings(found, given, **options))


def test_a_result_as_json_with_its_trace():
    found = definition(rule({"field": PUBLIC_BLOBS, "equals": True}))
    result = outcome(found, storage(allowBlobPublicAccess=True), explain=True)
    data = result.to_json()
    assert data["outcome"] == "Deny"
    assert data["acts"] is True
    assert data["resource"] == f"{GROUP}/providers/{STORAGE}/stapp"
    assert [step["path"] for step in data["trace"]] == ["if.allOf[0]", "if.allOf[1]"]
    assert "resource_after" not in data


def test_no_trace_unless_explained():
    found = definition(rule({"field": PUBLIC_BLOBS, "equals": True}))
    assert outcome(found, storage()).trace == []


def test_an_effect_that_is_not_one_is_refused():
    with pytest.raises(InputError, match="'Mutate' is not an effect"):
        outcome(definition(rule({"field": "name", "exists": True}, "Mutate")), storage())


def test_a_rule_without_its_parts_is_refused():
    found = definition({"if": {"field": "name", "exists": True}, "then": {"effect": "audit"}})
    found.rule = {"if": found.rule["if"], "then": {}}
    with pytest.raises(InputError, match="then has no effect"):
        outcome(found, storage())
    found.rule = {"if": found.rule["if"], "then": "audit"}
    with pytest.raises(InputError, match="then is an object"):
        outcome(found, storage())
    found.rule = {"then": {"effect": "audit"}}
    with pytest.raises(InputError, match=r"the policy rule has no (then|if)"):
        outcome(found, storage())


def test_indexed_mode_needs_the_types_capabilities():
    found = definition(
        {"if": {"field": "name", "exists": True}, "then": {"effect": "audit"}}, mode="Indexed"
    )
    with pytest.raises(
        InputError, match=re.escape("do not say whether Microsoft.Web/sites has them")
    ) as raised:
        outcome(found, {"type": "Microsoft.Web/sites", "name": "app"})
    assert "azure policy aliases Microsoft.Web --save aliases.json" in (raised.value.hint or "")


def test_indexed_mode_evaluates_a_type_with_tags_and_a_location():
    found = definition(
        {"if": {"field": "tags['env']", "exists": False}, "then": {"effect": "audit"}},
        mode="Indexed",
    )
    assert outcome(found, storage()).outcome == "Audit"


def test_modify_refuses_an_alias_it_cannot_change():
    found = definition(
        rule(
            {"field": "name", "exists": True},
            "modify",
            details={
                "operations": [{"operation": "addOrReplace", "field": PUBLIC_BLOBS, "value": False}]
            },
        )
    )
    with pytest.raises(InputError, match="is not modifiable"):
        outcome(found, storage())


@pytest.mark.parametrize(
    ("details", "message"),
    [
        (None, "Modify needs details"),
        ({"operations": []}, "Modify needs operations"),
        ({"operations": ["x"]}, "an operation is an object"),
        (
            {"operations": [{"operation": "replace", "field": "tags['a']", "value": 1}]},
            "is not a Modify operation",
        ),
        ({"operations": [{"operation": "remove", "field": TLS}]}, "removes tags only"),
        (
            {
                "operations": [
                    {
                        "operation": "add",
                        "field": "tags",
                        "value": {},
                        "condition": "[equals(field('name'), 'x')]",
                    }
                ]
            },
            "cannot call field",
        ),
        (
            {"operations": [{"operation": "add", "field": 1, "value": 1}]},
            "field names a field, not a number",
        ),
        (
            {
                "operations": [
                    {"operation": "add", "field": f"{STORAGE}/networkAcls.ipRules[*]", "value": 1}
                ]
            },
            "not an array's members",
        ),
    ],
)
def test_modify_operations_azure_refuses(details, message):
    then = {} if details is None else {"details": details}
    found = definition(rule({"field": "name", "exists": True}, "modify", **then))
    with pytest.raises(InputError, match=message):
        outcome(found, storage())


def test_modify_skips_an_operation_whose_condition_is_false_and_sets_every_member():
    found = definition(
        rule(
            {"field": "name", "exists": True},
            "modify",
            details={
                "operations": [
                    {
                        "operation": "addOrReplace",
                        "field": "tags",
                        "value": {"a": "1"},
                        "condition": "[equals(1, 2)]",
                    },
                    {
                        "operation": "add",
                        "field": f"{STORAGE}/networkAcls.defaultAction",
                        "value": "Deny",
                    },
                    {
                        "operation": "addOrReplace",
                        "field": f"{STORAGE}/networkAcls.ipRules[*].action",
                        "value": "Allow",
                    },
                ]
            },
        )
    )
    result = outcome(found, storage(networkAcls={"ipRules": [{"value": "a"}, {"value": "b"}]}))
    assert result.outcome == "Modify"
    assert "tags" not in result.resource_after
    acls = result.resource_after["properties"]["networkAcls"]
    assert acls["defaultAction"] == "Deny"
    assert acls["ipRules"] == [{"value": "a", "action": "Allow"}, {"value": "b", "action": "Allow"}]


def test_a_modify_condition_that_is_not_true_or_false_fails():
    found = definition(
        rule(
            {"field": "name", "exists": True},
            "modify",
            details={
                "operations": [
                    {"operation": "add", "field": "tags['a']", "value": "1", "condition": "yes"}
                ]
            },
        )
    )
    assert outcome(found, storage()).outcome == "failed"


@pytest.mark.parametrize(
    ("details", "message"),
    [
        (["x"], "each entry is an object"),
        ([{"field": f"{STORAGE}/networkAcls.ipRules[*].value", "value": "a"}], r"\(\[\*\] last\)"),
        ([{"field": "name.sub", "value": "a"}], "is not a field a policy rule can name"),
    ],
)
def test_append_entries_that_cannot_be_applied(details, message):
    found = definition(rule({"field": "name", "exists": True}, "append", details=details))
    with pytest.raises(InputError, match=message):
        outcome(found, storage())


def test_append_into_a_value_that_is_not_an_object_is_refused():
    found = definition(
        rule(
            {"field": "name", "exists": True},
            "append",
            details={"field": "tags['a']", "value": "1"},
        )
    )
    with pytest.raises(InputError, match="does not lead to a property"):
        outcome(found, {**storage(), "tags": "not an object"})
    star = definition(
        rule(
            {"field": "name", "exists": True},
            "append",
            details=[{"field": f"{STORAGE}/networkAcls.ipRules[*]", "value": [{"value": "x"}]}],
        )
    )
    with pytest.raises(InputError, match="does not lead to an array"):
        outcome(star, storage(networkAcls="closed"))


def test_append_of_the_value_already_there_changes_nothing():
    found = definition(
        rule(
            {"field": "name", "exists": True},
            "append",
            details=[{"field": "tags", "value": {"a": "1"}}],
        )
    )
    result = outcome(found, {**storage(), "tags": {"A": "1"}})
    assert result.outcome == "Append"
    assert result.resource_after["tags"] == {"A": "1"}


def test_append_takes_its_value_from_an_expression():
    found = definition(
        rule(
            {"field": "name", "exists": True},
            "append",
            details=[
                {
                    "field": f"{STORAGE}/networkAcls.ipRules[*]",
                    "value": [{"value": "[parameters('ip')]"}],
                }
            ],
        ),
        parameters={"ip": {"type": "String", "defaultValue": "10.0.0.1"}},
    )
    result = outcome(found, storage())
    assert result.resource_after["properties"]["networkAcls"]["ipRules"] == [{"value": "10.0.0.1"}]


def deploy_rule(**details):
    return definition(rule({"field": "name", "exists": True}, "deployIfNotExists", details=details))


def child(name, owner="stapp", group="rg-app"):
    return {
        "type": f"{STORAGE}/blobServices",
        "name": name,
        "id": f"{GROUP.replace('rg-app', group)}/providers/{STORAGE}/{owner}/blobServices/{name}",
    }


def test_deploy_if_not_exists_looks_under_the_resource_for_a_child_type():
    found = deploy_rule(type=f"{STORAGE}/blobServices", name="default")
    assert outcome(found, storage(), related=[child("default")]).outcome == "compliant"
    assert (
        outcome(found, storage(), related=[child("default", owner="other")]).outcome
        == "DeployIfNotExists"
    )
    assert outcome(found, storage(), related=[child("other")]).outcome == "DeployIfNotExists"


def test_if_not_exists_looks_in_the_resource_group_or_subscription():
    vault = {
        "type": "Microsoft.KeyVault/vaults",
        "name": "kv",
        "id": f"{GROUP}/providers/Microsoft.KeyVault/vaults/kv",
    }
    elsewhere = {**vault, "id": vault["id"].replace("rg-app", "rg-other")}
    in_group = deploy_rule(type="Microsoft.KeyVault/vaults")
    assert outcome(in_group, storage(), related=[vault]).outcome == "compliant"
    assert outcome(in_group, storage(), related=[elsewhere]).outcome == "DeployIfNotExists"
    named_group = deploy_rule(type="Microsoft.KeyVault/vaults", resourceGroupName="rg-other")
    assert outcome(named_group, storage(), related=[elsewhere]).outcome == "compliant"
    in_subscription = deploy_rule(type="Microsoft.KeyVault/vaults", existenceScope="Subscription")
    assert outcome(in_subscription, storage(), related=[elsewhere]).outcome == "compliant"
    other_subscription = {
        **vault,
        "id": vault["id"].replace(GROUP.split("/")[2], "44444444-4444-4444-4444-444444444444"),
    }
    assert (
        outcome(in_subscription, storage(), related=[other_subscription]).outcome
        == "DeployIfNotExists"
    )


@pytest.mark.parametrize(
    ("details", "message"),
    [
        (None, "DeployIfNotExists needs details"),
        ("x", "details is an object"),
        ({}, "needs details.type"),
    ],
)
def test_if_not_exists_details_azure_refuses(details, message):
    then = {} if details is None else {"details": details}
    found = definition(rule({"field": "name", "exists": True}, "deployIfNotExists", **then))
    with pytest.raises(InputError, match=message):
        outcome(found, storage())


def test_an_existence_condition_reads_the_related_resource_and_field_the_resource():
    found = definition(
        rule(
            {"field": "name", "exists": True},
            "auditIfNotExists",
            details={
                "type": DIAGNOSTICS,
                "existenceCondition": {
                    "allOf": [
                        {"field": "name", "equals": "to-law"},
                        {"value": "[field('name')]", "equals": "stapp"},
                    ]
                },
            },
        )
    )
    setting = {"type": DIAGNOSTICS, "name": "to-law", "properties": {}}
    result = outcome(found, storage(), related=[setting], explain=True)
    assert result.outcome == "compliant"
    assert result.related == "to-law"
    assert [step.shown_path for step in result.trace][-2:] == [
        "then.details.existenceCondition.allOf[0]",
        "then.details.existenceCondition.allOf[1]",
    ]


def test_a_definition_with_an_nsg_rule_counts_its_members():
    found = definition(
        {
            "if": {
                "allOf": [
                    {"field": "type", "equals": NSG},
                    {"count": {"field": f"{NSG}/securityRules[*]"}, "greater": 0},
                ]
            },
            "then": {"effect": "audit"},
        }
    )
    assert (
        outcome(found, {"type": NSG, "name": "nsg", "properties": {"securityRules": [{}]}}).outcome
        == "Audit"
    )
