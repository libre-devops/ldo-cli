import pytest

from fakes.ids import SUBSCRIPTION
from fakes.policy import GROUP, IP_VALUES, NSG, RULES, STORAGE, TLS, catalogue, storage
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.microsoft.policy import aliases, resources
from libre_devops_helpers.microsoft.policy.resources import Resource, resolve


def value(resource, name, stars=None):
    return resolve(Resource.from_json(resource), name, catalogue(), stars)


def test_a_resource_needs_to_be_an_object_with_a_type():
    with pytest.raises(InputError, match="is not a JSON object"):
        Resource.from_json([])
    with pytest.raises(InputError, match="has no type"):
        Resource.from_json({"name": "x"})


def test_a_resource_group_is_named_as_a_policy_rule_names_it():
    group = Resource.from_json(
        {"type": "Microsoft.Resources/resourceGroups", "id": GROUP, "name": "rg-app"}
    )
    assert group.type == resources.RESOURCE_GROUP
    assert (group.subscription, group.resource_group) == (SUBSCRIPTION, "rg-app")


def test_a_resource_reads_its_place_from_its_id():
    child = Resource.from_json(
        {
            "type": f"{NSG}/securityRules",
            "name": "r",
            "id": f"{GROUP}/providers/{NSG}/nsg/securityRules/r",
        }
    )
    assert (child.full_name, child.resource_group, child.subscription) == (
        "nsg/r",
        "rg-app",
        SUBSCRIPTION,
    )
    bare = Resource.from_json({"type": STORAGE, "name": "st"})
    assert (bare.id, bare.full_name, bare.subscription, bare.resource_group) == ("", "st", "", "")


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("name", "stapp"),
        ("Type", STORAGE),
        ("kind", "StorageV2"),
        ("location", "eastus2"),
        ("identity.type", "SystemAssigned"),
        ("identity.userAssignedIdentities", None),
        ("extendedLocation.name", "edge"),
        ("extendedLocation.type", None),
        ("tags", {"Env": "prd", "a.b": "dots", "it's": "quote"}),
        ("tags['env']", "prd"),
        ("tags[a.b]", "dots"),
        ("tags['it''s']", "quote"),
        ("tags.missing", None),
        ("fullName", "stapp"),
    ],
)
def test_the_fields_azure_policy_reads_itself(name, expected):
    resource = {
        **storage(),
        "location": "East US 2",
        "kind": "StorageV2",
        "identity": {"type": "SystemAssigned"},
        "extendedLocation": {"name": "edge"},
        "tags": {"Env": "prd", "a.b": "dots", "it's": "quote"},
    }
    found = value(resource, name)
    assert (found.value, found.collection) == (expected, False)


def test_tags_on_a_resource_without_any():
    assert value(storage(), "tags['env']").value is None


def test_an_alias_reads_its_path_in_any_case():
    found = value({**storage(), "properties": {"MinimumTLSVersion": "TLS1_2"}}, TLS)
    assert found.value == "TLS1_2"
    assert found.as_function_value() == "TLS1_2"


def test_a_missing_value_is_null_and_empty_text_to_field():
    found = value(storage(), TLS)
    assert found.values == [None]
    assert found.as_function_value() == ""


def test_a_star_alias_is_every_member():
    resource = storage(networkAcls={"ipRules": [{"value": "a"}, {"other": 1}, {"value": "c"}]})
    found = value(resource, IP_VALUES)
    assert found.collection
    assert found.values == ["a", None, "c"]
    assert found.as_function_value() == ["a", None, "c"]


def test_a_star_alias_of_a_missing_array_has_no_members():
    found = value(storage(), IP_VALUES)
    assert (found.values, found.collection) == ([], True)
    assert value(storage(networkAcls={"ipRules": "not a list"}), IP_VALUES).values == []


def test_an_alias_of_another_type_reads_nothing():
    other = {"type": NSG, "name": "nsg", "properties": {"minimumTlsVersion": "TLS1_0"}}
    assert value(other, TLS).values == [None]
    star = value(other, IP_VALUES)
    assert (star.values, star.collection) == ([], True)


def test_a_bound_star_reads_the_member_alone():
    resource = {
        "type": NSG,
        "name": "nsg",
        "properties": {"securityRules": [{"properties": {"access": "Allow"}}]},
    }
    member = {"properties": {"access": "Deny"}}
    stars = {("properties", "securityrules[*]"): member}
    found = value(resource, f"{RULES}.access", stars)
    assert (found.values, found.collection) == (["Deny"], False)
    assert found.as_function_value() == ["Deny"]


@pytest.mark.parametrize(
    ("name", "message"),
    [
        ("properties.minimumTlsVersion", "is not a field a policy rule can name"),
        (f"{STORAGE}/nonsense", "is not an alias of Microsoft.Storage/storageAccounts"),
        ("Microsoft.Web/sites/httpsOnly", "is not in the aliases given"),
    ],
)
def test_names_that_are_neither_a_field_nor_a_known_alias(name, message):
    with pytest.raises(InputError, match=message) as raised:
        value(storage(), name)
    if "aliases given" in message:
        assert "azure policy aliases Microsoft.Web --save aliases.json" in (raised.value.hint or "")


def test_paths_that_cannot_be_followed_and_counts_of_what_is_not_an_array():
    odd = aliases.Alias(f"{STORAGE}/odd", "properties.list[0].name", resource_type=STORAGE)
    with pytest.raises(InputError, match="cannot be followed offline"):
        resources.path_segments(odd)
    with pytest.raises(InputError, match=r"count.field must be an alias of an array's members"):
        resources.star_prefix(catalogue().alias(IP_VALUES))
    assert resources.star_prefix(catalogue().alias(RULES)) == ("properties", "securityrules[*]")
    assert resources.under(("properties",), ["Properties", "x"])
    assert resources.normal_location(None) is None
    assert resources.tag_name("name") is None
