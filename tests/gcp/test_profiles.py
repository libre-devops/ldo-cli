import pytest

from fakes.gcp import NO_CONFIGURATION, PROJECT, FakeGcloud, gcloud_runner, no_gcloud
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.gcp.process import GcloudError
from libre_devops_helpers.gcp.profiles import (
    PROJECT_ENV,
    Profile,
    project_from_env,
    require_configuration_name,
    require_project_id,
    resolve,
)


@pytest.mark.parametrize("name", ["default", "audit", "a", "prod-eu-2"])
def test_a_configuration_name_is_taken(name):
    assert require_configuration_name(f" {name} ") == name


@pytest.mark.parametrize("name", ["", "--evil", "-x", "Audit", "has space", "a\nb", "9lives"])
def test_a_name_that_could_be_an_option_or_anything_else_is_refused(name):
    with pytest.raises(InputError, match="is not a gcloud configuration name") as caught:
        require_configuration_name(name)
    assert "gcloud config configurations list" in caught.value.hint


@pytest.mark.parametrize("project", [PROJECT, "abcdef", "a" + "b" * 29, "415104041262"])
def test_a_projects_id_or_number_is_taken(project):
    assert require_project_id(f" {project} ") == project


@pytest.mark.parametrize(
    "project",
    ["", "short", "My-Project", "ends-with-", "has space", "a/b/../c", "x" * 31, "pro\nject"],
)
def test_anything_else_is_refused_before_it_reaches_a_url(project):
    with pytest.raises(InputError, match="is not a Google Cloud project") as caught:
        require_project_id(project)
    assert "my-project-123" in caught.value.hint


def test_the_environment_names_a_project_gclouds_variable_first():
    assert project_from_env({}) is None
    assert project_from_env({PROJECT_ENV[0]: " "}) is None
    named = {PROJECT_ENV[2]: "third-project", PROJECT_ENV[1]: "second-project"}
    assert project_from_env(named) == "second-project"
    assert project_from_env({**named, PROJECT_ENV[0]: "first-project"}) == "first-project"
    with pytest.raises(InputError):
        project_from_env({PROJECT_ENV[0]: "Not One"})


def test_a_project_that_is_asked_for_needs_no_gcloud():
    runner, _fake = gcloud_runner(no_gcloud)
    assert resolve(None, PROJECT, {}, runner) == Profile(None, PROJECT)
    assert resolve("audit", "415104041262", {}, runner) == Profile("audit", "415104041262")
    assert resolve(None, None, {PROJECT_ENV[1]: PROJECT}, runner) == Profile(None, PROJECT)


def test_gcloud_is_asked_for_its_configurations_project():
    runner, fake = gcloud_runner(FakeGcloud({"default": PROJECT, "audit": None}))
    assert resolve(None, None, {}, runner) == Profile(None, PROJECT)
    assert resolve("audit", None, {}, runner) == Profile("audit", None)
    assert fake.calls == [
        ["config", "get-value", "project"],
        ["config", "get-value", "project", "--configuration", "audit"],
    ]


def test_a_profile_says_what_it_is():
    assert Profile("audit", None).label == "audit"
    assert Profile(None, PROJECT).label == "(gcloud's active configuration)"


def test_without_a_gcloud_that_runs_there_is_no_project_and_no_error():
    def missing(args):
        raise FileNotFoundError("gcloud")

    runner, _fake = gcloud_runner(missing)
    assert resolve(None, None, {}, runner) == Profile(None, None)


def test_a_gcloud_that_fails_to_read_its_configuration_says_why():
    warning = NO_CONFIGURATION.format(name="audit")
    runner, _fake = gcloud_runner(lambda args: (1, "", warning + "ERROR: broken\n"))
    with pytest.raises(GcloudError, match="gcloud config get-value project failed") as caught:
        resolve("audit", None, {}, runner)
    assert "no configuration called audit" in (caught.value.hint or "")
    runner, _fake = gcloud_runner(lambda args: (3, "", ""))
    with pytest.raises(GcloudError, match="failed: exit code 3"):
        resolve(None, None, {}, runner)


def test_a_bad_name_never_reaches_gcloud():
    runner, _fake = gcloud_runner(no_gcloud)
    with pytest.raises(InputError):
        resolve("--evil", None, {}, runner)
    with pytest.raises(InputError):
        resolve(None, "Not A Project", {}, runner)
