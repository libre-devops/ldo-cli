"""The app registration's Terraform asks for what the commands need, and for nothing else.

``deploy/app-registration/main.tf`` lists each area's permissions by hand, and its README lists them
again for the reader. The code's own list is what ``entra token`` checks a token against (the
``REQUIREMENTS`` of each feature), so both are held to that one here, an area at a time. What the
variables do with the lists is tested by ``terraform test``, which ``just terraform`` runs.
"""

import re
from pathlib import Path

import pytest
from typer.main import get_command

from libre_devops_helpers.cli.app import app
from libre_devops_helpers.cli.commands.token import REQUIREMENTS
from libre_devops_helpers.core import brand
from libre_devops_helpers.microsoft.resources import (
    ARM_APP_ID,
    KEY_VAULT_APP_ID,
    LOG_ANALYTICS_APP_ID,
    MDE_APP_ID,
    Requirement,
)

FOLDER = Path(__file__).resolve().parents[2] / "deploy" / "app-registration"

# The area each Graph feature belongs to, by the first words of its name.
AREA = {
    "Message Center": "messages",
    "copilot": "copilot",
    "entra": "entra",
    "hunting": "defender",
    "intune": "intune",
    "pim": "pim",
    "planner": "messages",
    "xdr": "defender",
}

# What stays out of reach until its area is in write_areas: every change, and the lists Microsoft
# has no read-only permission for.
NEEDS_WRITE = {
    "copilot apps publish",
    "pim entra requests",
    "pim groups requests",
    "planner tasks created",
    "xdr incidents changed",
    "xdr indicators",
}

# Access to these rests on the person's role in the service, so no feature names a permission.
NO_REQUIREMENTS = {
    "azure": {"user_impersonation"},
    "key_vault": {"user_impersonation"},
    "log_analytics": {"Data.Read"},
}

# Command groups that call no Microsoft API as this app: files, other services and ldo itself.
NOT_THIS_APP = {
    "aws",
    "az",
    "config",
    "confluence",
    "device",  # another name for devices
    "gcp",
    "jira",
    "json",
    "network",
    "profiles",
    "secret",
    "self-test",
    "snow",
    "terraform",
    "welcome",
    "yaml",
}


def block(name: str) -> str:
    """The text of one map in main.tf's locals, such as ``graph``."""
    text = (FOLDER / "main.tf").read_text(encoding="utf-8")
    found = re.search(rf"^  {name} = \{{\n(.*?)^  \}}", text, re.MULTILINE | re.DOTALL)
    assert found, f"main.tf has no local called {name}"
    return found.group(1)


def areas(name: str) -> dict[str, dict[str, set[str]]]:
    """Each area of a map: its permissions to ``read``, and those for ``write``."""
    found = {}
    for area, body in re.findall(r"^    (\w+) = \{[^\n]*\n(.*?)^    \}", block(name), re.M | re.S):
        lists = {
            key: set(re.findall(r'"([^"]+)"', values))
            for key, values in re.findall(r"(read|write)\s+= \[(.*?)\]", body, re.S)
        }
        found[area] = {"read": lists["read"], "write": lists.get("write", lists["read"])}
    return found


KNOWN = {**areas("graph"), **areas("apis")}


def needs(area: str) -> list[Requirement]:
    """What the features of one area need."""
    found = []
    for need in REQUIREMENTS:
        if need.resource == "mde":
            owner = "defender_for_endpoint"
        else:
            assert need.resource == "graph", need
            owner = next(a for words, a in AREA.items() if need.feature.startswith(words))
        if owner == area:
            found.append(need)
    return found


def unmet(area: str, have: set[str]) -> set[str]:
    """The area's features that the permissions in ``have`` do not cover."""
    return {
        need.feature
        for need in needs(area)
        if not all(have & set(one_of) for one_of in need.all_of)
    }


@pytest.mark.parametrize("area", KNOWN)
def test_an_area_alone_covers_its_own_features(area):
    assert needs(area) or area in NO_REQUIREMENTS
    assert unmet(area, KNOWN[area]["write"]) == set()
    left_out = {need.feature for need in needs(area)} & NEEDS_WRITE
    assert unmet(area, KNOWN[area]["read"]) == left_out


@pytest.mark.parametrize("area", KNOWN)
def test_an_area_asks_for_nothing_it_can_do_without(area):
    for mode, scopes in KNOWN[area].items():
        if area in NO_REQUIREMENTS:
            assert scopes == NO_REQUIREMENTS[area]
            continue
        covered = unmet(area, scopes)
        for scope in scopes:
            assert unmet(area, scopes - {scope}) > covered, f"{area} ({mode}): {scope}"


@pytest.mark.parametrize("area", KNOWN)
def test_a_permission_to_write_is_asked_for_only_where_reading_will_not_do(area):
    assert not [scope for scope in KNOWN[area]["read"] if "Write" in scope]
    for scope in KNOWN[area]["write"]:
        if "Write" in scope:
            weaker = KNOWN[area]["write"] - {scope} | {scope.replace("ReadWrite", "Read")}
            assert unmet(area, weaker), f"{area}: the Read form of {scope} covers everything"


def test_the_apis_are_the_ones_the_code_calls():
    ids = dict(
        re.findall(r'^    (\w+) = \{[^\n]*\n      client_id = "([^"]+)"', block("apis"), re.M)
    )
    assert ids == {
        "azure": ARM_APP_ID,
        "defender_for_endpoint": MDE_APP_ID,
        "key_vault": KEY_VAULT_APP_ID,
        "log_analytics": LOG_ANALYTICS_APP_ID,
    }


def test_the_app_is_for_one_tenant_and_holds_nothing_to_steal():
    # Everything the module is told, so that a secret, a certificate, another redirect or an app
    # permission cannot be added without changing this list.
    text = (FOLDER / "main.tf").read_text(encoding="utf-8")
    told = text[text.index("  service_principals = {\n") :]
    # Another key would replace every app already made. It is not the command's name, which
    # `just rebrand` rewrites.
    assert re.findall(r"^    (\w+) = \{$", told, re.M) == ["app"]
    assert set(re.findall(r"^      (\w+)\s+=", told, re.M)) == {
        "api_permissions",
        "delegated_permission_grants",
        "description",
        "display_name",
        "fallback_public_client_enabled",
        "microsoft_graph_delegated_scopes",
        "microsoft_graph_grant_admin_consent",
        "notes",
        "redirect_uris",
        "sign_in_audience",
    }
    for line in (
        r'sign_in_audience\s+= "AzureADMyOrg"',
        r"fallback_public_client_enabled\s+= true",
        r'redirect_uris\s+= \{ PublicClient = \["http://localhost"\] \}',
        r"microsoft_graph_delegated_scopes\s+= local\.chosen_graph",
        r"microsoft_graph_grant_admin_consent\s+= true",
        r"claim_values\s+= needs\.scopes",
    ):
        assert re.search(rf"^\s+{line}$", told, re.M), line


def test_the_variables_know_every_area():
    text = (FOLDER / "variables.tf").read_text(encoding="utf-8")
    lists = [set(re.findall(r'"(\w+)"', found)) for found in re.findall(r"\[(.*?)\]", text, re.S)]
    default, allowed, may_write = (found for found in lists if found)
    assert allowed == set(KNOWN)
    # Every area of Microsoft Graph, which each tenant has and whose permissions can only read.
    assert default == set(areas("graph"))
    assert may_write == {area for area, needs in KNOWN.items() if needs["read"] != needs["write"]}


def test_the_readme_lists_the_same_permissions():
    text = (FOLDER / "README.md").read_text(encoding="utf-8")
    table = {}
    for line in text.splitlines():
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) == 5 and cells[0].strip("`") in KNOWN:
            read, write = (set(re.findall(r"`([^`]+)`", cell)) for cell in cells[3:])
            table[cells[0].strip("`")] = {"read": read, "write": write or read}
    assert table == KNOWN


def test_the_readme_names_every_command_group():
    # So a new group is given an area, or added to NOT_THIS_APP.
    text = (FOLDER / "README.md").read_text(encoding="utf-8")
    groups = set(get_command(app).commands)
    assert groups >= NOT_THIS_APP
    missing = {g for g in groups - NOT_THIS_APP if f"`{brand.COMMAND} {g}" not in text}
    assert missing == set()
