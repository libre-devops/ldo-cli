"""Planning to publish an app package: reading its manifest, comparing it with the catalog,
and carrying the plans out through a client."""

import json
import zipfile

import pytest

from libre_devops_helpers.core.changes import AS_ASKED, CHANGED, FAILED, TO_CHANGE, Change
from libre_devops_helpers.core.errors import ApiError, InputError
from libre_devops_helpers.microsoft.copilot import publishing
from libre_devops_helpers.microsoft.copilot.catalog import CatalogApp

APP_ID = "aaaaaaaa-0000-0000-0000-000000000001"
MANIFEST_ID = "bbbbbbbb-0000-0000-0000-00000000000A"
# The catalog may give the manifest's id in other capitals.
CATALOG_MANIFEST_ID = MANIFEST_ID.lower()


def package_file(tmp_path, manifest=None, *, name="manifest.json", raw=None):
    """A zip holding ``manifest`` (or ``raw`` bytes) as ``name``."""
    path = tmp_path / "appPackage.zip"
    body = raw if raw is not None else json.dumps(manifest or manifest_json()).encode()
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(name, body)
        archive.writestr("color.png", b"png")
    return path


def manifest_json(version="1.1.0", **extra):
    return {"id": MANIFEST_ID, "version": version, "name": {"short": "Helper"}, **extra}


def package(tmp_path, version="1.1.0"):
    return publishing.read_package(package_file(tmp_path, manifest_json(version)))


def catalog_app(*versions, method="organization", external_id=CATALOG_MANIFEST_ID):
    return CatalogApp.from_json(
        {
            "id": APP_ID,
            "externalId": external_id,
            "displayName": "Helper",
            "distributionMethod": method,
            "appDefinitions": [
                {"id": f"def-{version}", "version": version, "publishingState": state}
                for version, state in versions
            ],
        }
    )


class FakePublisher:
    """Records what it was asked to publish; fails when told to."""

    def __init__(self, fail=False):
        self.calls = []
        self.fail = fail

    def publish(self, package, *, review):
        self.calls.append(("publish", None, package, review))
        if self.fail:
            raise ApiError("refused")
        return catalog_app()

    def update(self, app_id, package, *, review):
        self.calls.append(("update", app_id, package, review))


# Reading a package ------------------------------------------------------------------------


def test_a_package_gives_its_bytes_and_what_its_manifest_says(tmp_path):
    path = package_file(tmp_path)
    read = publishing.read_package(path)
    assert (read.app_id, read.version, read.name) == (MANIFEST_ID, "1.1.0", "Helper")
    assert read.content == path.read_bytes()


def test_a_manifest_with_a_byte_order_mark_and_no_short_name_is_read(tmp_path):
    raw = b"\xef\xbb\xbf" + json.dumps({"id": MANIFEST_ID, "version": "1.0.0"}).encode()
    read = publishing.read_package(package_file(tmp_path, raw=raw))
    assert read.name == MANIFEST_ID


@pytest.mark.parametrize(
    ("raw", "name", "said"),
    [
        (b"{}", "folder/manifest.json", "has no manifest.json at its root"),
        (b"{nope", "manifest.json", "manifest.json is not JSON"),
        (b"[]", "manifest.json", "manifest.json is not a JSON object"),
        (json.dumps(manifest_json(id="x")).encode(), "manifest.json", "id is not a GUID"),
        (json.dumps(manifest_json(version=" ")).encode(), "manifest.json", "no version"),
    ],
    ids=["no-manifest", "not-json", "not-object", "bad-id", "no-version"],
)
def test_a_package_whose_manifest_cannot_be_used_is_refused(tmp_path, raw, name, said):
    with pytest.raises(InputError, match=said):
        publishing.read_package(package_file(tmp_path, raw=raw, name=name))


def test_a_file_that_is_not_a_zip_or_not_there_is_refused(tmp_path):
    text = tmp_path / "notes.zip"
    text.write_text("not a zip", encoding="utf-8")
    with pytest.raises(InputError, match="is not a zip"):
        publishing.read_package(text)
    with pytest.raises(InputError, match="cannot read"):
        publishing.read_package(tmp_path / "missing.zip")


# A new app ------------------------------------------------------------------------------


def test_a_new_app_is_published_or_submitted_for_review(tmp_path):
    read = package(tmp_path)
    assert publishing.plan_new(read, []).changes == (
        Change("version", None, "1.1.0"),
        Change("state", None, "published"),
    )
    assert publishing.plan_new(read, [], review=True).changes[1] == Change(
        "state", None, "submitted"
    )


def test_an_app_in_the_catalog_already_is_not_published_again(tmp_path):
    planned = publishing.plan_new(package(tmp_path), [catalog_app(("1.0.0", "published"))])
    assert planned.changes == ()
    assert planned.problem == (
        f"in the catalog already as {APP_ID} (a new version goes with --update {APP_ID})"
    )


@pytest.mark.parametrize(
    ("version", "said"),
    [("0.9.0", "none starting with 0"), ("1.0.0-beta", "only numbers separated by dots")],
)
def test_a_version_the_catalog_refuses_is_not_sent(tmp_path, version, said):
    planned = publishing.plan_new(package(tmp_path, version), [])
    assert planned.changes == ()
    assert said in planned.problem


# A new version --------------------------------------------------------------------------


def test_a_new_version_shows_the_version_from_and_to(tmp_path):
    app = catalog_app(("1.0.0", "published"))
    planned = publishing.plan_update(package(tmp_path), app)
    assert planned.changes == (Change("version", "1.0.0", "1.1.0"),)
    assert planned.app == app


def test_a_new_version_after_a_rejected_one_shows_the_state_too(tmp_path):
    app = catalog_app(("1.0.0", "published"), ("1.0.1", "rejected"))
    planned = publishing.plan_update(package(tmp_path), app, review=True)
    assert planned.changes == (
        Change("version", "1.0.1", "1.1.0"),
        Change("state", "rejected", "submitted"),
    )


def test_a_new_version_of_an_app_with_none_read(tmp_path):
    planned = publishing.plan_update(package(tmp_path), catalog_app())
    assert planned.changes == (
        Change("version", None, "1.1.0"),
        Change("state", None, "published"),
    )


@pytest.mark.parametrize(
    ("state", "review"), [("published", False), ("published", True), ("submitted", True)]
)
def test_a_version_the_app_has_already_is_as_asked(tmp_path, state, review):
    app = catalog_app(("1.0.0", "published"), ("1.1.0", state))
    planned = publishing.plan_update(package(tmp_path), app, review=review)
    assert (planned.changes, planned.problem) == ((), "")


@pytest.mark.parametrize(
    ("versions", "said"),
    [
        ((("1.1.0", "submitted"),), "waiting for review of version 1.1.0 already"),
        ((("1.1.0", "rejected"),), "rejected at version 1.1.0"),
        ((("1.1.0", ""),), "at version 1.1.0 in the catalog already (state unknown)"),
        ((("1.2.0", "published"),), "at version 1.2.0 in the catalog already, later than"),
    ],
    ids=["waiting", "rejected", "unknown", "newer"],
)
def test_a_version_that_cannot_be_published_is_left_alone(tmp_path, versions, said):
    planned = publishing.plan_update(package(tmp_path), catalog_app(*versions))
    assert planned.changes == ()
    assert said in planned.problem


def test_only_the_organisations_own_app_from_the_same_manifest_is_updated(tmp_path):
    store = publishing.plan_update(package(tmp_path), catalog_app(method="store"))
    assert store.problem == "a store app, which only its publisher updates"
    other = catalog_app(external_id="cccccccc-0000-0000-0000-000000000001")
    assert (
        "published from another manifest"
        in publishing.plan_update(package(tmp_path), other).problem
    )
    zero = publishing.plan_update(package(tmp_path, "0.2.0"), catalog_app())
    assert "none starting with 0" in zero.problem


# Carrying plans out ---------------------------------------------------------------------


def test_without_write_nothing_is_sent(tmp_path):
    client = FakePublisher()
    plans = [publishing.plan_new(package(tmp_path), [])]
    outcomes, stopped = publishing.carry_out(client, plans, write=False)
    assert [one.result for one in outcomes] == [TO_CHANGE]
    assert (client.calls, stopped) == ([], None)


def test_with_write_a_new_app_is_published_and_a_new_version_updates_its_app(tmp_path):
    client = FakePublisher()
    read = package(tmp_path)
    plans = [
        publishing.plan_new(read, []),
        publishing.plan_update(read, catalog_app(("1.0.0", "published"))),
        publishing.plan_update(read, catalog_app(("1.1.0", "published"))),
    ]
    outcomes, stopped = publishing.carry_out(client, plans, write=True)
    assert [one.result for one in outcomes] == [CHANGED, CHANGED, AS_ASKED]
    assert stopped is None
    assert client.calls == [
        ("publish", None, read.content, False),
        ("update", APP_ID, read.content, False),
    ]


def test_a_package_sent_for_review_is_submitted_rather_than_changed(tmp_path):
    client = FakePublisher()
    plans = [publishing.plan_new(package(tmp_path), [], review=True)]
    outcomes, _ = publishing.carry_out(client, plans, write=True)
    assert [one.result for one in outcomes] == [publishing.SUBMITTED_FOR_REVIEW]
    assert client.calls[0][3] is True


def test_a_refusal_stops_the_run(tmp_path):
    outcomes, stopped = publishing.carry_out(
        FakePublisher(fail=True), [publishing.plan_new(package(tmp_path), [])], write=True
    )
    assert [one.result for one in outcomes] == [FAILED]
    assert isinstance(stopped, ApiError)


def test_more_than_the_limit_changes_nothing(tmp_path):
    client = FakePublisher()
    plans = [publishing.plan_new(package(tmp_path), [])] * 2
    with pytest.raises(InputError, match="2 apps would change"):
        publishing.carry_out(client, plans, write=True, limit=1)
    assert client.calls == []
