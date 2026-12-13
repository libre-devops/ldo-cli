from urllib.parse import parse_qs, urlsplit

import pytest

from fakes.http import fake_session
from fakes.ids import TENANT
from fakes.policy import STORAGE, STORAGE_PROVIDER, TLS
from fakes.tokens import StaticTokens
from libre_devops_helpers.core.errors import ApiError, InputError, NotFoundError
from libre_devops_helpers.microsoft.policy import PolicyClient
from libre_devops_helpers.microsoft.policy.client import split_type


def client(handler):
    session, adapter = fake_session(handler)
    return PolicyClient.create(StaticTokens(), TENANT, session=session), adapter


def test_aliases_are_read_at_the_tenant_with_their_types_expanded():
    policy, adapter = client(lambda request: (200, STORAGE_PROVIDER))
    found = policy.aliases([STORAGE])
    url = urlsplit(adapter.requests[0].url)
    assert url.path == "/providers/Microsoft.Storage"
    assert parse_qs(url.query) == {
        "api-version": ["2021-04-01"],
        "$expand": ["resourceTypes/aliases"],
    }
    assert list(found.types) == [STORAGE.lower()]
    assert found.alias(TLS) is not None


def test_a_namespace_gives_all_its_types_and_is_read_once():
    policy, adapter = client(lambda request: (200, STORAGE_PROVIDER))
    found = policy.aliases(["Microsoft.Storage", f"{STORAGE}/blobServices"])
    assert len(found) == 2
    assert len(adapter.requests) == 1


def test_a_type_the_provider_lacks_is_not_found():
    policy, _ = client(lambda request: (200, STORAGE_PROVIDER))
    with pytest.raises(NotFoundError, match=r"no resource type Microsoft\.Storage/nonsense"):
        policy.aliases(["Microsoft.Storage/nonsense"])


def test_a_provider_that_does_not_exist_is_not_found():
    policy, _ = client(lambda request: (404, {"error": {"code": "InvalidResourceNamespace"}}))
    with pytest.raises(NotFoundError, match=r"no resource provider Microsoft\.Nonsense"):
        policy.provider("Microsoft.Nonsense")


def test_other_errors_are_raised_as_they_are():
    policy, _ = client(lambda request: (400, {"error": {"code": "Boom"}}))
    with pytest.raises(ApiError):
        policy.provider("Microsoft.Storage")


@pytest.mark.parametrize(
    "name", ["storage", "Microsoft.Storage/../x", "Microsoft.Storage/a b", "Microsoft.Storage\n"]
)
def test_names_that_are_not_types_are_refused_before_any_request(name):
    with pytest.raises(InputError, match="is not a resource type or a provider namespace"):
        split_type(name)


def test_split_type():
    assert split_type("Microsoft.Network/virtualNetworks/subnets") == (
        "Microsoft.Network",
        "virtualNetworks/subnets",
    )
    assert split_type("Microsoft.Network") == ("Microsoft.Network", "")
