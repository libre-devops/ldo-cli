import json

import pytest

from fakes.policy import IP_VALUES, STORAGE, STORAGE_PROVIDER, TLS, catalogue
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.microsoft.policy import aliases


def test_a_provider_gives_its_types_capabilities_and_aliases():
    found = aliases.from_provider(STORAGE_PROVIDER)
    assert [item.name for item in found] == [STORAGE, f"{STORAGE}/blobServices"]
    accounts = found[0]
    assert accounts.indexed
    assert accounts.supports_tags
    assert accounts.supports_location
    assert not found[1].indexed
    tls = accounts.aliases[TLS.lower()]
    assert (tls.path, tls.modifiable, tls.resource_type) == (
        "properties.minimumTlsVersion",
        True,
        STORAGE,
    )
    assert not accounts.aliases[IP_VALUES.lower()].modifiable
    assert accounts.aliases[IP_VALUES.lower()].is_array_member
    # No defaultPath: the newest API version's path.
    assert accounts.aliases[f"{STORAGE}/sku.name".lower()].path == "sku.name"
    assert len(accounts.aliases) == 3


def test_a_provider_gives_only_the_types_wanted():
    found = aliases.from_provider(STORAGE_PROVIDER, [f"{STORAGE}/BLOBSERVICES"])
    assert [item.name for item in found] == [f"{STORAGE}/blobServices"]


def test_an_alias_with_no_path_at_all_is_left_out():
    provider = {
        "namespace": "Microsoft.Test",
        "resourceTypes": [
            {"resourceType": "things", "aliases": [{"name": "Microsoft.Test/things/a"}]}
        ],
    }
    assert aliases.from_provider(provider)[0].aliases == {}


def test_a_catalogue_saved_reads_back_the_same(tmp_path):
    path = tmp_path / "deep" / "aliases.json"
    original = aliases.Catalogue(aliases.from_provider(STORAGE_PROVIDER))
    aliases.write(path, original)
    read = aliases.read(path)
    assert read.to_json() == original.to_json()
    assert read.source == str(path)
    assert read.alias(TLS.upper()).modifiable
    assert read.resource_type(STORAGE.lower()).indexed
    assert len(read) == 2
    written = json.loads(path.read_text("utf-8"))
    assert list(written["resourceTypes"]) == [STORAGE, f"{STORAGE}/blobServices"]


def test_merging_replaces_the_types_given_and_keeps_the_rest():
    first = catalogue()
    second = aliases.Catalogue([aliases.ResourceType(STORAGE, (), {})])
    merged = first.merged(second)
    assert not merged.resource_type(STORAGE).indexed
    assert merged.resource_type("Microsoft.Network/networkSecurityGroups") is not None


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("not json", "is not JSON"),
        ('{"resourceTypes": []}', "is not a file of aliases"),
        ('{"version": 9, "resourceTypes": {}}', "is version 9 of the aliases file"),
    ],
)
def test_a_file_that_is_not_one_of_aliases_is_refused(tmp_path, content, message):
    path = tmp_path / "aliases.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(InputError, match=message):
        aliases.read(path)


def test_hints_name_the_command_that_fetches_aliases():
    hint = aliases.missing_hint("Microsoft.Storage/storageAccounts/x", "tests/aliases.json")
    assert "azure policy aliases Microsoft.Storage --save tests/aliases.json" in hint
    assert "--save aliases.json" in aliases.missing_hint("Microsoft.Storage", "")
    assert aliases.resource_type_of_alias("tags") is None
    assert aliases.resource_type_of_alias("Microsoft.Storage/x") == "Microsoft.Storage"
