import json

from fakes.aws import (
    ACCOUNT,
    ENV,
    REGION,
    ROLE_ARN,
    ROOT_ARN,
    FakeAccount,
    FakeAwsCli,
    error_reply,
    no_aws_cli,
    run,
)
from libre_devops_helpers.aws import SIGN_IN_HINT, AwsCliError
from libre_devops_helpers.core.errors import ApiError, AuthError, InputError


def test_whoami_shows_the_account_and_who_is_signed_in():
    result, adapter = run(["aws", "whoami"])
    assert result.exit_code == 0, result.output
    for expected in (ACCOUNT, "assumed-role", "AWSReservedSSO_ReadOnly_0a1b", "ana@example.com"):
        assert expected in result.stdout
    assert "(the AWS CLI's default)" in result.stdout
    assert "root user" not in result.stderr
    assert adapter.requests[0].url == f"https://sts.{REGION}.amazonaws.com/"


def test_whoami_as_json_is_one_record():
    result, _adapter = run(["aws", "whoami", "-o", "json"])
    assert json.loads(result.stdout) == {
        "profile": None,
        "region": REGION,
        "account_id": ACCOUNT,
        "partition": "aws",
        "kind": "assumed-role",
        "name": "AWSReservedSSO_ReadOnly_0a1b",
        "session": "ana@example.com",
        "root": False,
        "arn": ROLE_ARN,
        "user_id": "AROAEXAMPLE:ana@example.com",
    }


def test_whoami_as_csv_is_one_row():
    result, _adapter = run(["aws", "whoami", "-p", "audit", "-o", "csv"], cli=_two_profiles())
    header, row = result.stdout.strip().splitlines()
    assert header == "PROFILE,REGION,ACCOUNT,KIND,NAME,SESSION,ARN"
    assert row.startswith(f"audit,eu-central-1,{ACCOUNT},assumed-role,")


def test_the_root_user_is_warned_about_and_still_shown():
    result, _adapter = run(["aws", "whoami", "-o", "json"], account=FakeAccount(ROOT_ARN, ACCOUNT))
    assert result.exit_code == 0, result.output
    record = json.loads(result.stdout)
    assert (record["kind"], record["root"], record["name"], record["session"]) == (
        "root",
        True,
        None,
        None,
    )
    assert "warning: this is the account's root user" in result.stderr


def test_a_named_profile_and_region_are_the_ones_used():
    cli = _two_profiles()
    result, adapter = run(["aws", "whoami", "-p", "audit", "--region", "us-west-2"], cli=cli)
    assert result.exit_code == 0, result.output
    assert adapter.requests[0].url == "https://sts.us-west-2.amazonaws.com/"
    assert "audit" in result.stdout
    # The region was given, so the AWS CLI is asked only for the profile's credentials.
    assert cli.calls == [
        ["configure", "export-credentials", "--format", "process", "--profile", "audit"]
    ]


def test_the_environments_access_key_needs_no_aws_cli():
    environ = {**ENV, "AWS_REGION": "us-east-2"}
    result, adapter = run(["aws", "whoami"], cli=no_aws_cli, environ=environ)
    assert result.exit_code == 0, result.output
    assert adapter.requests[0].url == "https://sts.us-east-2.amazonaws.com/"
    assert "X-Amz-Security-Token" not in adapter.requests[0].headers


def test_a_sign_in_that_has_run_out_says_how_to_sign_in_again():
    result, adapter = run(["aws", "whoami"], cli=FakeAwsCli(signed_in=False))
    assert isinstance(result.exception, AuthError)
    assert "the AWS CLI is not signed in" in str(result.exception)
    assert result.exception.hint == SIGN_IN_HINT
    assert adapter.requests == []


def test_a_profile_the_aws_cli_does_not_have_is_an_error_before_anything_is_sent():
    result, adapter = run(["aws", "whoami", "-p", "nope"])
    assert isinstance(result.exception, AwsCliError)
    assert "no profile called nope" in (result.exception.hint or "")
    assert adapter.requests == []


def test_a_name_or_region_that_cannot_be_one_never_reaches_the_aws_cli():
    for args in (["-p", "--evil"], ["-p=-x"], ["--region", "nowhere"]):
        result, adapter = run(["aws", "whoami", *args], cli=no_aws_cli)
        assert isinstance(result.exception, InputError), args
        assert adapter.requests == []


def test_what_aws_refuses_is_said_with_its_own_code():
    def refuse(request):
        return (403, error_reply("ExpiredToken", "The security token included is expired"))

    result, _adapter = run(["aws", "whoami"], account=refuse)
    assert isinstance(result.exception, ApiError)
    assert "AWS STS: HTTP 403 ExpiredToken" in str(result.exception)
    assert result.exception.hint == SIGN_IN_HINT


def _two_profiles() -> FakeAwsCli:
    return FakeAwsCli({"default": REGION, "audit": "eu-central-1"})
