"""The copilot apps commands, end to end over a fake app catalog: list, show and publish."""

import json
import zipfile
from urllib.parse import parse_qs, urlsplit

import pytest

from fakes.tenant import az_responder, run, usage_error
from fakes.tokens import graph_claims, make_jwt
from libre_devops_helpers.core.errors import ConfigError, InputError, NotFoundError
from libre_devops_helpers.microsoft.copilot import validation
from libre_devops_helpers.microsoft.copilot.findings import FAIL, WARN, Finding

APPS = "/v1.0/appCatalogs/teamsApps"
APP_ID = "aaaaaaaa-0000-0000-0000-000000000001"
MANIFEST_ID = "bbbbbbbb-0000-0000-0000-000000000001"


def app_json(*versions):
    """The catalog's app for MANIFEST_ID, with ``versions`` as (version, state) pairs."""
    return {
        "id": APP_ID,
        "externalId": MANIFEST_ID,
        "displayName": "Helper",
        "distributionMethod": "Organization",
        "appDefinitions": [
            {
                "id": f"def-{version}",
                "teamsAppId": APP_ID,
                "version": version,
                "publishingState": state,
                "shortDescription": "Answers questions",
                "lastModifiedDateTime": "2026-12-01T10:00:00Z",
            }
            for version, state in versions
        ],
    }


class Catalog:
    """The organisation's catalog: answers what the commands read, and records each
    publish."""

    def __init__(self, *apps):
        self.apps = list(apps)
        self.sent = []

    def __call__(self, request):
        parts = urlsplit(request.url)
        assert parts.netloc == "graph.microsoft.com", request.url
        asked = {key: values[0] for key, values in parse_qs(parts.query).items()}
        if request.method == "POST":
            self.sent.append((parts.path, asked, request.headers["Content-Type"], request.body))
            if parts.path == APPS:
                return (201, {"id": APP_ID, "externalId": MANIFEST_ID})
            return (204, b"")
        assert parts.path == APPS, request.url
        found = self.apps
        wanted = asked["$filter"]
        if wanted.startswith("id eq"):
            found = [app for app in self.apps if wanted == f"id eq '{app['id']}'"]
        elif wanted.startswith("externalId eq"):
            found = [app for app in self.apps if wanted == f"externalId eq '{app['externalId']}'"]
        return (200, {"value": found})


@pytest.fixture
def checked(monkeypatch):
    """The offline check, finding nothing wrong unless a test says otherwise."""
    found: list[Finding] = []
    monkeypatch.setattr(validation, "validate_zip", lambda path, content: found)
    return found


@pytest.fixture
def package(tmp_path):
    path = tmp_path / "appPackage.zip"
    manifest = {"id": MANIFEST_ID, "version": "1.1.0", "name": {"short": "Helper"}}
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("manifest.json", json.dumps(manifest))
    return path


def apps(config_file, catalog, *args, az=None):
    return run(config_file, catalog, ["copilot", "apps", *args], az=az)


def table(result) -> list[list[str]]:
    return [line.split(",") for line in result.stdout.splitlines()[1:]]


# Reading --------------------------------------------------------------------------------


def test_list_gives_each_app_its_latest_version_and_both_ids(config_file):
    catalog = Catalog(app_json(("1.0.0", "published"), ("1.1.0", "submitted")))
    result = apps(config_file, catalog, "list", "-o", "csv")
    assert result.exit_code == 0, result.output
    lines = result.stdout.splitlines()
    assert lines[0] == "APP,VERSION,STATE,CHANGED,ID,MANIFEST ID"
    row = lines[1].split(",")
    assert row[:3] == ["Helper", "1.1.0", "submitted"]
    assert row[4:] == [APP_ID, MANIFEST_ID]
    assert "1 app(s) in the catalog (profile tenant)" in result.stderr


def test_list_as_json_has_every_version(config_file):
    result = apps(config_file, Catalog(app_json(("1.0.0", "published"))), "list", "-o", "json")
    assert json.loads(result.stdout) == [
        {
            "name": "Helper",
            "id": APP_ID,
            "manifest_id": MANIFEST_ID,
            "distribution_method": "organization",
            "version": "1.0.0",
            "state": "published",
            "versions": [
                {
                    "id": "def-1.0.0",
                    "version": "1.0.0",
                    "state": "published",
                    "short_description": "Answers questions",
                    "changed": "2026-12-01T10:00:00+00:00",
                }
            ],
        }
    ]


def test_show_gives_the_app_and_its_versions_newest_first(config_file):
    catalog = Catalog(app_json(("1.0.0", "published"), ("1.1.0", "rejected")))
    result = apps(config_file, catalog, "show", APP_ID)
    assert result.exit_code == 0, result.output
    assert "Manifest ID" in result.stdout
    versions = result.stdout.split("Versions", 1)[1]
    assert versions.index("1.1.0") < versions.index("1.0.0")
    shown = apps(config_file, catalog, "show", MANIFEST_ID, "-o", "json")
    assert json.loads(shown.stdout)["state"] == "rejected"


def test_show_an_app_the_catalog_does_not_have(config_file):
    result = apps(config_file, Catalog(), "show", APP_ID)
    assert isinstance(result.exception, NotFoundError)


# Publishing -----------------------------------------------------------------------------


def test_without_write_publish_only_says_what_it_would_publish(config_file, checked, package):
    catalog = Catalog()
    result = apps(config_file, catalog, "publish", str(package), "-o", "csv")
    assert result.exit_code == 3, result.output
    assert result.stdout.splitlines()[0] == "APP,PACKAGE,CHANGE,FROM,TO,RESULT"
    assert table(result) == [
        ["Helper", "appPackage.zip", "version", "-", "1.1.0", "to change"],
        ["Helper", "appPackage.zip", "state", "-", "published", "to change"],
    ]
    assert catalog.sent == []
    assert "1 app(s) to change, 0 as asked already (--write makes the changes)" in result.stderr


def test_publish_with_write_sends_the_zip(config_file, checked, package):
    catalog = Catalog()
    result = apps(config_file, catalog, "publish", str(package), "--write", "-o", "json")
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == [
        {
            "app": "Helper",
            "package": "appPackage.zip",
            "result": "changed",
            "changes": [
                {"field": "version", "from": None, "to": "1.1.0"},
                {"field": "state", "from": None, "to": "published"},
            ],
        }
    ]
    assert catalog.sent == [(APPS, {}, "application/zip", package.read_bytes())]


def test_update_publishes_a_new_version_of_the_app(config_file, checked, package):
    catalog = Catalog(app_json(("1.0.0", "published")))
    args = ["publish", str(package), "--update", APP_ID, "--write", "-o", "csv"]
    result = apps(config_file, catalog, *args)
    assert result.exit_code == 0, result.output
    assert table(result) == [["Helper", "appPackage.zip", "version", "1.0.0", "1.1.0", "changed"]]
    assert [sent[0] for sent in catalog.sent] == [f"{APPS}/{APP_ID}/appDefinitions"]


def test_review_submits_the_package_and_the_run_waits_for_it(config_file, checked, package):
    catalog = Catalog(app_json(("1.0.0", "published")))
    args = ["publish", str(package), "--update", MANIFEST_ID, "--review", "--write"]
    result = apps(config_file, catalog, *args, "-o", "csv")
    assert result.exit_code == 3, result.output
    assert table(result)[-1][-1] == "submitted for review"
    assert catalog.sent[0][1] == {"requiresReview": "true"}
    assert "1 app(s) submitted for review" in result.stderr


def test_an_app_in_the_catalog_already_is_not_published_again(config_file, checked, package):
    catalog = Catalog(app_json(("1.0.0", "published")))
    result = apps(config_file, catalog, "publish", str(package), "--write", "-o", "csv")
    assert result.exit_code == 3, result.output
    assert catalog.sent == []
    assert (
        f"app Helper was in the catalog already as {APP_ID} (a new version goes with "
        f"--update {APP_ID}): left alone" in " ".join(result.stderr.split())
    )


def test_a_version_published_already_is_as_asked(config_file, checked, package):
    catalog = Catalog(app_json(("1.0.0", "published"), ("1.1.0", "published")))
    args = ["publish", str(package), "--update", APP_ID, "--write", "-o", "csv"]
    result = apps(config_file, catalog, *args)
    assert result.exit_code == 0, result.output
    assert table(result) == [["Helper", "appPackage.zip", "-", "-", "-", "as asked already"]]
    assert catalog.sent == []


def test_the_bytes_checked_are_the_bytes_sent(config_file, package, monkeypatch):
    read = []

    def replaced(path, content):
        path.write_bytes(b"another file by now")
        read.append(content)
        return []

    monkeypatch.setattr(validation, "validate_zip", replaced)
    catalog = Catalog()
    kept = package.read_bytes()
    result = apps(config_file, catalog, "publish", str(package), "--write")
    assert result.exit_code == 0, result.output
    assert read == [kept]
    assert [sent[3] for sent in catalog.sent] == [kept]


def test_a_package_that_fails_the_offline_check_is_refused(config_file, checked, package):
    checked.extend(
        Finding(FAIL, "appPackage.zip!manifest.json", "$.name", "schema", f"problem {number}")
        for number in range(5)
    )
    checked.append(Finding(WARN, "appPackage.zip", "", "store", "only a warning"))
    catalog = Catalog()
    result = apps(config_file, catalog, "publish", str(package))
    assert isinstance(result.exception, InputError)
    said = str(result.exception)
    assert "fails 5 check(s): appPackage.zip!manifest.json $.name: problem 0" in said
    assert said.endswith("problem 2; and 2 more")
    assert "copilot validate" in (result.exception.hint or "")
    assert catalog.sent == []


def test_a_profile_that_signs_in_as_an_application_is_refused(config_file, checked, package):
    catalog = Catalog()
    result = apps(config_file, catalog, "publish", str(package), "-p", "app")
    assert isinstance(result.exception, ConfigError)
    assert "signs in as an application (auth = 'client-secret')" in str(result.exception)
    assert "no application permission" in (result.exception.hint or "")
    assert catalog.sent == []


def test_an_azure_cli_signed_in_as_a_service_principal_is_refused(config_file, checked, package):
    def service_principal(args):
        if args[:2] == ["account", "get-access-token"]:
            claims = graph_claims(idtyp="app", scp=None, roles=["AppCatalog.ReadWrite.All"])
            return (
                0,
                json.dumps({"accessToken": make_jwt(claims), "expires_on": 4_102_444_800}),
                "",
            )
        return az_responder(args)

    catalog = Catalog()
    result = apps(config_file, catalog, "publish", str(package), az=service_principal)
    assert isinstance(result.exception, ConfigError)
    assert str(result.exception) == "profile 'tenant' signs in as an application"


def test_a_package_that_is_not_there_is_a_usage_error(config_file, tmp_path):
    result = apps(config_file, Catalog(), "publish", str(tmp_path / "missing.zip"))
    assert result.exit_code == 2
    assert "does not exist" in usage_error(result)
