from fakes.gcp import ENV, PROJECT, TOKEN, FakeGcloud, FakeGoogle, gcloud_runner
from fakes.http import fake_session
from libre_devops_helpers.cli.runtime import Runtime
from libre_devops_helpers.gcp import Profile


def runtime(state=None, environ=None):
    runner, fake = gcloud_runner(state or FakeGcloud({"default": PROJECT, "audit": None}))
    session = fake_session(FakeGoogle())[0]
    made = Runtime(gcloud_runner=runner, environ=environ or {}, session=session)
    return made, fake


def test_a_profile_is_a_gcloud_configuration_by_name_or_the_active_one():
    made, fake = runtime()
    assert made.gcp.profile(None) == Profile(None, PROJECT)
    assert made.gcp.profile("audit") == Profile("audit", None)
    assert made.gcp.profile("audit", "other-project") == Profile("audit", "other-project")
    assert [call[:3] for call in fake.calls] == [["config", "get-value", "project"]] * 2
    assert made.gcp is made.gcp


def test_the_environment_names_the_project_and_the_token_without_gcloud():
    made, fake = runtime(environ={**ENV, "GOOGLE_CLOUD_PROJECT": PROJECT})
    profile = made.gcp.profile(None)
    assert profile == Profile(None, PROJECT)
    assert made.gcp.identity(profile).caller().email
    assert fake.calls == []


def test_gcloud_is_asked_for_a_profiles_token_once():
    made, fake = runtime()
    profile = made.gcp.profile(None, PROJECT)
    assert made.gcp.token(profile)() == TOKEN
    assert made.gcp.identity(profile).caller().email
    assert made.gcp.resource_manager(profile).project(PROJECT).id == PROJECT
    assert fake.calls == [["auth", "print-access-token"]]


def test_each_client_is_closed_when_the_command_ends():
    made, _fake = runtime()
    profile = made.gcp.profile(None, PROJECT)
    clients = [made.gcp.identity(profile), made.gcp.resource_manager(profile)]
    closed = []
    for client in clients:
        client.api.close = lambda client=client: closed.append(client)
    made.close()
    assert closed == clients[::-1] or closed == clients
