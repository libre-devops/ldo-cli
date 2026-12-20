"""The app catalog client, over a fake Graph: listing, finding one app, and publishing."""

from urllib.parse import parse_qs, urlsplit

import pytest

from fakes.http import fake_session, routes
from fakes.ids import TENANT
from fakes.tokens import StaticTokens
from libre_devops_helpers.core.errors import AmbiguousError, ApiError, InputError, NotFoundError
from libre_devops_helpers.microsoft.copilot.catalog import (
    WRITE_HINT,
    CatalogApp,
    CatalogClient,
    version_key,
)

APPS = "/v1.0/appCatalogs/teamsApps"
APP_ID = "aaaaaaaa-0000-0000-0000-000000000001"
MANIFEST_ID = "bbbbbbbb-0000-0000-0000-000000000001"
OTHER_APP_ID = "aaaaaaaa-0000-0000-0000-000000000002"
ZIP = b"PK\x03\x04 a package"


def definition(version, state="published"):
    return {
        "id": f"def-{version}",
        "teamsAppId": APP_ID,
        "displayName": "Helper",
        "version": version,
        "publishingState": state,
        "shortDescription": "Answers questions",
        "lastModifiedDateTime": "2026-12-01T10:00:00Z",
    }


def app_json(app_id=APP_ID, *versions, method="organization"):
    return {
        "id": app_id,
        "externalId": MANIFEST_ID,
        "displayName": "Helper",
        "distributionMethod": method,
        "appDefinitions": [definition(version) for version in versions],
    }


def query(request) -> dict[str, str]:
    return {key: values[0] for key, values in parse_qs(urlsplit(request.url).query).items()}


def catalog(handler):
    session, adapter = fake_session(handler)
    return CatalogClient.create(StaticTokens(), TENANT, session=session), adapter


def test_apps_are_the_organisations_own_with_their_versions_oldest_first():
    listed = {"value": [app_json(APP_ID, "1.10.0", "1.2.0", method="Organization")]}
    client, adapter = catalog(routes({APPS: (200, listed)}))
    [app] = client.apps()
    assert query(adapter.requests[0]) == {
        "$filter": "distributionMethod eq 'organization'",
        "$expand": "appDefinitions",
    }
    assert [one.version for one in app.definitions] == ["1.2.0", "1.10.0"]
    latest = app.latest
    assert latest is not None
    assert latest.version == "1.10.0"
    assert app.organisation_owned
    assert latest.changed is not None
    assert latest.changed.year == 2026


def test_an_app_without_definitions_has_no_latest_version():
    app = CatalogApp.from_json({"id": APP_ID, "distributionMethod": "store"})
    assert app.latest is None
    assert not app.organisation_owned


def test_one_app_by_its_catalog_id_or_else_its_manifest_id():
    def answer(request):
        wanted = query(request)["$filter"]
        assert query(request)["$expand"] == "appDefinitions"
        if wanted == f"id eq '{APP_ID}'":
            return (200, {"value": [app_json(APP_ID, "1.0.0")]})
        if wanted == f"externalId eq '{MANIFEST_ID}'":
            return (200, {"value": [app_json(APP_ID, "1.0.0")]})
        return (200, {"value": []})

    client, adapter = catalog(routes({APPS: answer}))
    assert client.app(APP_ID.upper()).id == APP_ID
    assert len(adapter.requests) == 1
    assert client.app(MANIFEST_ID).id == APP_ID
    assert len(adapter.requests) == 3
    with pytest.raises(NotFoundError, match="no app in the catalog"):
        client.app(OTHER_APP_ID)


def test_a_manifest_id_two_apps_give_is_ambiguous():
    def answer(request):
        if query(request)["$filter"].startswith("id eq"):
            return (200, {"value": []})
        return (200, {"value": [app_json(APP_ID), app_json(OTHER_APP_ID)]})

    client, _ = catalog(routes({APPS: answer}))
    with pytest.raises(AmbiguousError, match="2 apps in the catalog"):
        client.app(MANIFEST_ID)


def test_an_id_that_is_not_a_guid_is_refused_before_anything_is_sent():
    client, adapter = catalog(routes({}))
    with pytest.raises(InputError, match="not an app id"):
        client.app("x' or id ne '")
    with pytest.raises(InputError, match="not a manifest id"):
        client.by_external_id("../apps")
    assert adapter.requests == []


def test_publish_sends_the_zip_as_it_is_and_gives_the_app_made():
    made = {"id": APP_ID, "externalId": MANIFEST_ID, "displayName": "Helper"}
    client, adapter = catalog(routes({APPS: (201, made)}))
    app = client.publish(ZIP, review=False)
    assert (app.id, app.external_id) == (APP_ID, MANIFEST_ID)
    request = adapter.requests[0]
    assert (request.method, request.body) == ("POST", ZIP)
    assert request.headers["Content-Type"] == "application/zip"
    assert query(request) == {}


def test_publish_for_review_asks_for_it():
    client, adapter = catalog(routes({APPS: (201, {"id": APP_ID})}))
    client.publish(ZIP, review=True)
    assert query(adapter.requests[0]) == {"requiresReview": "true"}


def test_publish_is_never_sent_again_after_an_error():
    client, adapter = catalog(routes({APPS: (503, {"error": {"code": "Busy"}})}))
    with pytest.raises(ApiError):
        client.publish(ZIP, review=False)
    assert len(adapter.requests) == 1


def test_update_posts_a_new_definition_to_the_app():
    path = f"{APPS}/{APP_ID}/appDefinitions"
    client, adapter = catalog(routes({path: (204, b"")}))
    assert client.update(APP_ID.upper(), ZIP, review=False) is None
    assert adapter.requests[0].body == ZIP

    submitted = definition("1.1.0", "submitted")
    client, adapter = catalog(routes({path: (201, submitted)}))
    made = client.update(APP_ID, ZIP, review=True)
    assert made is not None
    assert made.state == "submitted"
    assert query(adapter.requests[0]) == {"requiresReview": "true"}


def test_a_refusal_in_a_successful_answer_is_an_error_naming_each_problem():
    refused = {
        "error": {
            "code": "BadRequest",
            "message": "Bad request",
            "innerError": {
                "code": "UnableToParseTeamsAppManifest",
                "details": [
                    {
                        "code": "VersionHasMajorLessThan1",
                        "message": "App version shouldn't start with '0'",
                        "target": "version",
                    },
                    {"message": "Short name is too long", "target": "name.short"},
                ],
            },
        }
    }
    client, _ = catalog(routes({APPS: (200, refused)}))
    with pytest.raises(ApiError) as error:
        client.publish(ZIP, review=False)
    assert str(error.value) == (
        "App catalog (Microsoft Graph): version: App version shouldn't start with '0' "
        "(VersionHasMajorLessThan1); name.short: Short name is too long"
    )
    assert error.value.code == "UnableToParseTeamsAppManifest"
    assert "1.0.0 or later" in (error.value.hint or "")


def test_a_refusal_with_no_details_says_what_graph_said():
    client, _ = catalog(routes({APPS: (200, {"error": {"message": "No"}})}))
    with pytest.raises(ApiError, match=r"Graph\): No$"):
        client.publish(ZIP, review=False)


def test_a_refused_permission_says_what_publishing_needs():
    client, _ = catalog(routes({APPS: (403, {"error": {"code": "Forbidden"}})}))
    with pytest.raises(ApiError) as error:
        client.publish(ZIP, review=False)
    assert error.value.hint == WRITE_HINT


def test_another_error_is_left_as_it_is():
    client, _ = catalog(routes({APPS: (409, {"error": {"code": "Conflict", "message": "x"}})}))
    with pytest.raises(ApiError) as error:
        client.publish(ZIP, review=False)
    assert error.value.status == 409
    assert error.value.hint != WRITE_HINT


@pytest.mark.parametrize(
    ("version", "key"),
    [("1.2.0", (1, 2, 0)), (" 10.0 ", (10, 0)), ("1.0.0-beta", None), ("1..0", None), ("", None)],
)
def test_a_version_compares_as_numbers_when_it_is_written_as_them(version, key):
    assert version_key(version) == key
