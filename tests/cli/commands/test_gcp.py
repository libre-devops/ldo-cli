import json

from fakes.gcp import (
    EMAIL,
    ENV,
    NUMBER,
    ORGANISATION,
    PROJECT,
    SERVICE_ACCOUNT,
    SUBJECT,
    FakeGcloud,
    FakeGoogle,
    no_gcloud,
    run,
)
from libre_devops_helpers.core.errors import ApiError, AuthError, InputError
from libre_devops_helpers.gcp import SIGN_IN_HINT, GcloudError


def test_whoami_shows_the_account_and_the_project_it_reads():
    result, adapter = run(["gcp", "whoami"])
    assert result.exit_code == 0, result.output
    for expected in (EMAIL, "user", PROJECT, NUMBER, ORGANISATION, "ACTIVE"):
        assert expected in result.stdout
    assert "(gcloud's active configuration)" in result.stdout
    assert [request.url for request in adapter.requests] == [
        "https://oauth2.googleapis.com/tokeninfo",
        f"https://cloudresourcemanager.googleapis.com/v3/projects/{PROJECT}",
    ]


def test_whoami_as_json_is_one_record():
    result, _adapter = run(["gcp", "whoami", "-o", "json"])
    assert json.loads(result.stdout) == {
        "profile": None,
        "account": EMAIL,
        "kind": "user",
        "subject": SUBJECT,
        "project_id": PROJECT,
        "project_number": NUMBER,
        "project_name": "My project",
        "parent": ORGANISATION,
        "state": "ACTIVE",
    }


def test_whoami_as_csv_is_one_row():
    cli = FakeGcloud({"default": None, "audit": PROJECT})
    google = FakeGoogle(SERVICE_ACCOUNT)
    result, _adapter = run(["gcp", "whoami", "-p", "audit", "-o", "csv"], cli=cli, google=google)
    header, row = result.stdout.strip().splitlines()
    assert header == "PROFILE,ACCOUNT,KIND,PROJECT,NUMBER,NAME,PARENT,STATE"
    assert row == (
        f"audit,{SERVICE_ACCOUNT},service-account,{PROJECT},{NUMBER},My project,"
        f"{ORGANISATION},ACTIVE"
    )
    assert cli.calls == [
        ["config", "get-value", "project", "--configuration", "audit"],
        ["auth", "print-access-token", "--configuration", "audit"],
    ]


def test_with_no_project_set_whoami_still_says_who_and_notes_it():
    cli = FakeGcloud({"default": None})
    result, adapter = run(["gcp", "whoami", "-o", "json"], cli=cli)
    assert result.exit_code == 0, result.output
    record = json.loads(result.stdout)
    assert record["account"] == EMAIL
    assert [record[key] for key in ("project_id", "project_number", "parent", "state")] == [
        None
    ] * 4
    assert "no project is set" in result.stderr
    assert len(adapter.requests) == 1
    table, _adapter = run(["gcp", "whoami"], cli=cli)
    assert table.exit_code == 0, table.output
    assert EMAIL in table.stdout


def test_a_named_project_is_the_one_read_and_gcloud_is_asked_only_for_the_token():
    cli = FakeGcloud()
    result, adapter = run(["gcp", "whoami", "--project", NUMBER], cli=cli)
    assert result.exit_code == 0, result.output
    assert adapter.requests[1].url.endswith(f"/v3/projects/{NUMBER}")
    assert cli.calls == [["auth", "print-access-token"]]


def test_a_pipelines_token_and_project_need_no_gcloud():
    environ = {**ENV, "CLOUDSDK_CORE_PROJECT": PROJECT}
    result, _adapter = run(["gcp", "whoami"], cli=no_gcloud, environ=environ)
    assert result.exit_code == 0, result.output
    assert PROJECT in result.stdout


def test_a_gcloud_that_is_signed_out_says_how_to_sign_in():
    result, adapter = run(["gcp", "whoami"], cli=FakeGcloud(signed_in=False))
    assert isinstance(result.exception, AuthError)
    assert result.exception.hint == SIGN_IN_HINT
    assert adapter.requests == []


def test_a_configuration_gcloud_does_not_have_is_named():
    result, _adapter = run(["gcp", "whoami", "-p", "nope"])
    assert isinstance(result.exception, GcloudError)
    assert "no configuration called nope" in (result.exception.hint or "")


def test_a_name_or_project_that_cannot_be_one_never_reaches_gcloud():
    for args in (["-p", "--evil"], ["-p=-x"], ["--project", "Not A Project"]):
        result, adapter = run(["gcp", "whoami", *args], cli=no_gcloud)
        assert isinstance(result.exception, InputError), args
        assert adapter.requests == []


def test_a_project_the_account_cannot_read_is_said_with_googles_own_status():
    result, _adapter = run(["gcp", "whoami", "--project", "no-such-project"])
    assert isinstance(result.exception, ApiError)
    assert "Google Cloud Resource Manager: HTTP 403 PERMISSION_DENIED" in str(result.exception)
    assert "may not read this, or it is not there" in (result.exception.hint or "")


def test_projects_lists_every_project_the_account_can_read():
    result, adapter = run(["gcp", "projects", "-o", "json"], cli=FakeGcloud({"default": None}))
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == [
        {
            "project_id": PROJECT,
            "project_number": NUMBER,
            "name": "My project",
            "parent": ORGANISATION,
            "state": "ACTIVE",
            "created": "2026-01-02T03:04:05.678000+00:00",
            "labels": {"environment": "dev", "managed_by": "terraform"},
        },
        {
            "project_id": "old-project-456",
            "project_number": "415104041263",
            "name": "Old",
            "parent": None,
            "state": "DELETE_REQUESTED",
            "created": "2026-01-02T03:04:05.678000+00:00",
            "labels": {},
        },
    ]
    assert adapter.requests[0].url.startswith(
        "https://cloudresourcemanager.googleapis.com/v3/projects:search"
    )


def test_projects_show_their_labels_on_one_line():
    result, _adapter = run(["gcp", "projects", "-o", "csv"])
    header, mine, old = result.stdout.strip().splitlines()
    assert header == "PROJECT,NUMBER,NAME,PARENT,STATE,LABELS"
    assert old.startswith("old-project-456,415104041263,Old,,DELETE_REQUESTED,")
    assert mine.split(",", 5)[5] == '"environment=dev, managed_by=terraform"'
    table, _adapter = run(["gcp", "projects"])
    assert PROJECT in table.stdout


ACTIONS = {"GITHUB_ACTIONS": "true"}
MASKS = [f"::add-mask::{NUMBER}", "::add-mask::123456789012"]


def test_in_github_actions_whoami_asks_for_the_numbers_to_be_hidden_before_it_shows_them():
    result, _adapter = run(["gcp", "whoami"], environ=ACTIONS)
    assert result.exit_code == 0, result.output
    assert result.stdout.splitlines()[:2] == MASKS
    assert NUMBER in "".join(result.stdout.splitlines()[2:])
    assert result.stderr.splitlines() == MASKS


def test_in_github_actions_what_a_script_reads_stays_data():
    result, _adapter = run(["gcp", "whoami", "-o", "json"], environ=ACTIONS)
    assert json.loads(result.stdout)["project_number"] == NUMBER
    assert result.stderr.splitlines() == MASKS
    csv, _adapter = run(["gcp", "whoami", "-o", "csv"], environ=ACTIONS)
    assert csv.stdout.startswith("PROFILE,ACCOUNT,")
    assert csv.stderr.splitlines() == MASKS


def test_in_github_actions_projects_asks_for_every_number_once():
    result, _adapter = run(["gcp", "projects", "-o", "tsv"], environ=ACTIONS)
    assert result.exit_code == 0, result.output
    assert result.stderr.splitlines() == [*MASKS, "::add-mask::415104041263"]
    assert "::add-mask::" not in result.stdout
    table, _adapter = run(["gcp", "projects"], environ=ACTIONS)
    assert table.stdout.splitlines()[:3] == [*MASKS, "::add-mask::415104041263"]


def test_outside_github_actions_nothing_is_asked_of_a_runner():
    for environ in ({}, {"GITHUB_ACTIONS": "false"}, {"CI": "true"}):
        for args in (["gcp", "whoami"], ["gcp", "projects"], ["gcp", "whoami", "-o", "json"]):
            result, _adapter = run(args, environ=environ)
            assert "::add-mask::" not in result.output


def test_with_no_project_there_is_no_number_to_hide():
    result, _adapter = run(
        ["gcp", "whoami"], cli=FakeGcloud({"default": None}), environ={**ENV, **ACTIONS}
    )
    assert result.exit_code == 0, result.output
    assert "::add-mask::" not in result.output
