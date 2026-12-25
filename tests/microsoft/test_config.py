import tomllib
from pathlib import Path

import pytest

from fakes.ids import CLIENT_ID, SUBSCRIPTION, TENANT
from libre_devops_helpers.core.errors import ConfigError
from libre_devops_helpers.microsoft.config import CONFIG_TEMPLATE, load_config, parse_config

PATH = Path("config.toml")


def config(**profile: object) -> dict[str, object]:
    return {"microsoft": {"profiles": {"prod": {"tenant_id": TENANT, **profile}}}}


def parse(data: dict[str, object]):
    return parse_config(data, PATH)


def test_template_parses_with_the_four_profiles_all_placeholders():
    parsed = parse_config(tomllib.loads(CONFIG_TEMPLATE), PATH)
    assert list(parsed.profiles) == ["prod", "dev", "prod-tenant", "test-tenant"]
    assert parsed.default_profile == "prod-tenant"
    assert all(profile.has_placeholder_ids for profile in parsed.profiles.values())
    with pytest.raises(ConfigError, match="placeholder"):
        parsed.get("test-tenant").require_real_ids()


def test_profile_ids_are_normalised_and_kind_follows_subscription():
    parsed = parse_config(config(subscription_id=SUBSCRIPTION.upper()), PATH)
    prod = parsed.get("prod")
    assert prod.subscription_id == SUBSCRIPTION
    assert prod.kind == "subscription"
    assert parse_config(config(), PATH).get("prod").kind == "tenant"


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (config(tenant="typo"), "unknown key"),
        ({"microsoft": {"defaults": "x", "profiles": {}}}, "unknown key"),
        (config(subscription_id="not-a-guid"), "must be a GUID"),
        ({"microsoft": {"profiles": {"prod": {}}}}, "tenant_id is required"),
        (
            {"microsoft": {"default_profile": "missing", **config()["microsoft"]}},
            "default_profile",
        ),
        (config(mde_url="http://api.securitycenter.microsoft.com"), "https"),
        (config(graph_url="https://graph.microsoft.com"), "unknown key"),
        (config(cloud="mars"), "cloud must be one of"),
        (config(auth="password"), "auth must be one of"),
        (config(auth="client-secret"), "needs a client_id"),
        (config(workspace_id="law-prd"), "must be a GUID"),
        (config(workspace_id=f"/subscriptions/{SUBSCRIPTION}/x"), "that is its resource id"),
        (config(workspace="law-soc", workspace_id=TENANT), "not both"),
        (config(workspace="/subscriptions/x"), "workspace: not an Azure resource id"),
        (config(workspace="a b"), "workspace: not a Log Analytics workspace"),
        ({"microsoft": {"profiles": {"Prod": {"tenant_id": TENANT}}}}, "lowercase"),
        ({"microsoft": {"profiles": {}}}, "at least one"),
        ({"ca_bundle": "x"}, r"no \[microsoft\] section"),
    ],
)
def test_invalid_config_is_rejected(data, message):
    with pytest.raises(ConfigError, match=message):
        parse_config(data, PATH)


def test_cloud_auth_and_workspace_are_read():
    parsed = parse_config(
        config(cloud="USGov", auth="client-secret", client_id=CLIENT_ID, workspace_id=TENANT),
        PATH,
    )
    prod = parsed.get("prod")
    assert prod.cloud.name == "usgov"
    assert prod.cloud.graph_url == "https://graph.microsoft.us"
    assert (prod.auth, prod.client_id, prod.workspace_id) == ("client-secret", CLIENT_ID, TENANT)


@pytest.mark.parametrize(
    ("given", "kept"),
    [
        ("law-soc", "law-soc"),
        (TENANT.upper(), TENANT),
        (
            f"subscriptions/{SUBSCRIPTION}/resourceGroups/rg-soc"
            "/providers/Microsoft.OperationalInsights/workspaces/law-soc",
            f"/subscriptions/{SUBSCRIPTION}/resourceGroups/rg-soc"
            "/providers/Microsoft.OperationalInsights/workspaces/law-soc",
        ),
    ],
    ids=["name", "workspace-id", "resource-id"],
)
def test_workspace_takes_any_of_its_names(given, kept):
    prod = parse(config(workspace=given)).get("prod")
    assert (prod.workspace, prod.workspace_id) == (kept, None)


def test_defaults_are_the_public_cloud_and_the_azure_cli():
    prod = parse_config(config(), PATH).get("prod")
    assert (prod.cloud.name, prod.auth, prod.mde_url) == ("public", "azure-cli", None)


def test_unknown_profile_lists_the_known_ones():
    with pytest.raises(ConfigError, match=r"configured: prod"):
        parse_config(config(), PATH).get("nope")


def test_load_config_reads_the_microsoft_section(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text(f'[microsoft.profiles.test-tenant]\ntenant_id = "{TENANT}"\n', encoding="utf-8")
    assert load_config(path).get("test-tenant").tenant_id == TENANT


def test_token_cache_defaults_to_a_file_and_is_read_for_delegated_profiles():
    device = config(auth="device-code", client_id=CLIENT_ID)
    assert parse(device).profiles["prod"].token_cache == "file"
    kept = config(auth="device-code", client_id=CLIENT_ID, token_cache="memory")
    assert parse(kept).profiles["prod"].token_cache == "memory"


@pytest.mark.parametrize(
    ("profile", "message"),
    [
        ({"token_cache": "disk"}, "token_cache must be one of memory, keychain, file"),
        ({"token_cache": "memory"}, "token_cache applies to"),
        (
            {"auth": "client-secret", "client_id": CLIENT_ID, "token_cache": "keychain"},
            "token_cache applies to",
        ),
    ],
)
def test_token_cache_is_checked(profile, message):
    with pytest.raises(ConfigError, match=message):
        parse(config(**profile))


def test_a_client_secret_profile_can_name_the_secret_its_keychain_holds():
    named = {"client_id": CLIENT_ID, "client_secret_keychain": "soc-app"}
    prod = parse(config(auth="client-secret", **named)).profiles["prod"]
    assert prod.client_secret_keychain == "soc-app"
    with pytest.raises(ConfigError, match='applies to auth = "client-secret"'):
        parse(config(auth="interactive", **named))


def test_a_client_secret_profile_can_give_the_command_that_prints_its_secret():
    named = {"client_id": CLIENT_ID, "client_secret_command": ["op", "read", "op://Work/SOC app"]}
    command = parse(config(auth="client-secret", **named)).profiles["prod"].client_secret_command
    assert command.setting == "client_secret_command"
    assert command.words == ("op", "read", "op://Work/SOC app")
    applies = 'client_secret_command applies to auth = "client-secret"'
    with pytest.raises(ConfigError, match=applies):
        parse(config(auth="interactive", **named))
    both = "set client_secret_keychain or client_secret_command, not both"
    with pytest.raises(ConfigError, match=both):
        parse(config(auth="client-secret", client_secret_keychain="soc-app", **named))
