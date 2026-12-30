import pytest

from fakes.gcp import NO_CONFIGURATION, SIGNED_OUT, gcloud_runner
from libre_devops_helpers.gcp.process import (
    CA_BUNDLE_ENV,
    INSTALL_HINT,
    SIGN_IN_HINT,
    GcloudError,
    GcloudRunner,
    clean_stderr,
    hint_for,
    missing_configuration,
    network_env,
    signed_out,
)


def test_an_error_is_read_without_the_prefix_gcloud_gives_each_line():
    assert clean_stderr(SIGNED_OUT) == (
        "You do not currently have an active account selected. Please run: "
        "$ gcloud auth login to obtain new credentials."
    )
    assert clean_stderr("ERROR: gcloud crashed (TypeError)\n") == "gcloud crashed (TypeError)"
    assert clean_stderr(None) == ""


def test_a_configuration_gcloud_does_not_have_says_how_to_list_them():
    detail = clean_stderr(NO_CONFIGURATION.format(name="audit") + SIGNED_OUT)
    assert missing_configuration(detail) == "audit"
    hint = hint_for(detail)
    assert hint is not None
    assert "no configuration called audit" in hint
    assert "gcloud config configurations list" in hint
    assert missing_configuration(clean_stderr(SIGNED_OUT)) is None


@pytest.mark.parametrize(
    "message",
    [
        clean_stderr(SIGNED_OUT),
        "There was a problem refreshing your current auth tokens: ('invalid_grant: Bad Request')",
        "Reauthentication failed. cannot prompt during non-interactive execution.",
    ],
    ids=["no-account", "refresh", "reauthentication"],
)
def test_a_sign_in_that_has_run_out_says_how_to_sign_in_again(message):
    assert signed_out(message)
    assert hint_for(message) == SIGN_IN_HINT


def test_any_other_error_has_no_hint():
    assert not signed_out("The project property is set to the empty string")
    assert hint_for("The project property is set to the empty string") is None


def test_a_failed_command_is_an_error_that_carries_its_hint():
    runner, fake = gcloud_runner(lambda args: (1, "", SIGNED_OUT))
    with pytest.raises(GcloudError, match="gcloud auth print-access-token failed") as caught:
        runner.run("auth", "print-access-token")
    assert caught.value.hint == SIGN_IN_HINT
    assert fake.calls == [["auth", "print-access-token"]]


def test_it_runs_on_the_same_network_as_everything_else_and_never_waits(monkeypatch):
    monkeypatch.setenv("LDO_PROXY_ADDRESS", "http://proxy.example:8080")
    monkeypatch.delenv(CA_BUNDLE_ENV, raising=False)
    monkeypatch.delenv("REQUESTS_CA_BUNDLE", raising=False)
    runner, fake = gcloud_runner(lambda args: (0, "ok", ""))
    assert runner.run("config", "list", env={"CLOUDSDK_CORE_PROJECT": "x"}) == "ok"
    env = fake.kwargs[0]["env"]
    assert env["HTTPS_PROXY"] == "http://proxy.example:8080"
    # gcloud does not read the bundle from where requests does, so it is told in its own way.
    assert env[CA_BUNDLE_ENV] == env["REQUESTS_CA_BUNDLE"]
    assert env["CLOUDSDK_CORE_DISABLE_PROMPTS"] == "1"
    assert env["CLOUDSDK_CORE_PROJECT"] == "x"


def test_certificates_gcloud_is_already_told_to_trust_are_left_alone(monkeypatch):
    monkeypatch.delenv("REQUESTS_CA_BUNDLE", raising=False)
    assert CA_BUNDLE_ENV not in network_env({CA_BUNDLE_ENV: "/etc/ssl/own.pem"})
    assert network_env({})[CA_BUNDLE_ENV]
    # A bundle requests is already told of is the caller's own business, and gcloud's too.
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", "/etc/ssl/own.pem")
    assert CA_BUNDLE_ENV not in network_env({})


def test_a_missing_gcloud_says_where_to_get_it(monkeypatch):
    monkeypatch.setenv("PATH", "")
    with pytest.raises(GcloudError, match="'gcloud' is not on PATH") as caught:
        GcloudRunner().run("--version")
    assert caught.value.hint == INSTALL_HINT
