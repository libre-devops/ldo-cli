import pytest

from fakes.aws import NO_PROFILE, SIGNED_OUT, aws_runner
from libre_devops_helpers.aws.process import (
    INSTALL_HINT,
    SIGN_IN_HINT,
    AwsCliError,
    AwsCliRunner,
    clean_stderr,
    hint_for,
    signed_out,
)


def test_an_error_is_read_without_the_prefix_the_aws_cli_gives_it():
    assert clean_stderr(NO_PROFILE.format(name="audit")) == (
        "The config profile (audit) could not be found"
    )
    assert clean_stderr("aws: error: argument --format: invalid choice\n") == (
        "argument --format: invalid choice"
    )
    assert clean_stderr(None) == ""


def test_a_profile_the_aws_cli_does_not_have_says_how_to_list_them():
    hint = hint_for(clean_stderr(NO_PROFILE.format(name="audit")))
    assert hint is not None
    assert "no profile called audit" in hint
    assert "aws configure list-profiles" in hint


@pytest.mark.parametrize(
    "message",
    [
        clean_stderr(SIGNED_OUT),
        'Unable to locate credentials. You can configure credentials by running "aws login".',
        "Error when retrieving token from sso: Token has expired and refresh failed",
        "Error loading SSO Token: Token for my-sso does not exist",
    ],
    ids=["login", "none", "sso-expired", "sso-missing"],
)
def test_a_sign_in_that_has_run_out_says_how_to_sign_in_again(message):
    assert signed_out(message)
    assert hint_for(message) == SIGN_IN_HINT


def test_any_other_error_has_no_hint():
    assert not signed_out("An error occurred (Throttling)")
    assert hint_for("An error occurred (Throttling)") is None


def test_a_failed_command_is_an_error_that_carries_its_hint():
    runner, fake = aws_runner(lambda args: (255, "", NO_PROFILE.format(name="audit")))
    with pytest.raises(AwsCliError, match="aws configure get region failed") as caught:
        runner.run("configure", "get", "region", "--profile", "audit")
    assert "no profile called audit" in (caught.value.hint or "")
    assert fake.calls == [["configure", "get", "region", "--profile", "audit"]]


def test_it_runs_on_the_same_network_as_everything_else(monkeypatch):
    monkeypatch.setenv("LDO_PROXY_ADDRESS", "http://proxy.example:8080")
    runner, fake = aws_runner(lambda args: (0, "ok", ""))
    assert runner.run("sts", "get-caller-identity", env={"AWS_PAGER": ""}) == "ok"
    env = fake.kwargs[0]["env"]
    assert env["HTTPS_PROXY"] == "http://proxy.example:8080"
    assert env["REQUESTS_CA_BUNDLE"]
    assert env["AWS_PAGER"] == ""


def test_a_missing_aws_cli_says_where_to_get_it(monkeypatch):
    monkeypatch.setenv("PATH", "")
    with pytest.raises(AwsCliError, match="'aws' is not on PATH") as caught:
        AwsCliRunner().run("--version")
    assert caught.value.hint == INSTALL_HINT
