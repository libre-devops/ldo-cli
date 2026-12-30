import json
from urllib.parse import urlsplit

from fakes.aws import (
    ACCOUNT,
    BUCKET_ARN,
    ENV,
    FUNCTION_ARN,
    REGION,
    REGIONS,
    ROLE_ARN,
    ROOT_ARN,
    USABLE,
    FakeAccount,
    FakeAwsCli,
    error_reply,
    no_aws_cli,
    refusal,
    run,
)
from fakes.http import json_body
from fakes.tenant import usage_error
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
    assert f"AWS STS in {REGION}: HTTP 403 ExpiredToken" in str(result.exception)
    assert result.exception.hint == SIGN_IN_HINT


def _two_profiles() -> FakeAwsCli:
    return FakeAwsCli({"default": REGION, "audit": "eu-central-1"})


def test_regions_lists_those_the_account_may_use():
    result, adapter = run(["aws", "regions", "-o", "json"])
    assert result.exit_code == 0, result.output
    found = json.loads(result.stdout)
    assert [item["region"] for item in found] == USABLE
    assert found[-1] == {"region": "eu-south-2", "status": "ENABLED", "enabled": True}
    assert adapter.requests[0].url == "https://account.us-east-1.amazonaws.com/listRegions"


def test_regions_all_adds_those_not_turned_on():
    result, _adapter = run(["aws", "regions", "--all", "-o", "csv"])
    lines = result.stdout.strip().splitlines()
    assert lines[0] == "REGION,STATUS"
    assert len(lines) == 1 + len(REGIONS)
    assert "ap-east-1,DISABLED" in lines
    assert "me-south-1,ENABLING" in lines


def test_regions_can_be_sorted_like_any_list():
    result, _adapter = run(["aws", "regions", "--sort", "region", "-o", "tsv"])
    assert result.exit_code == 0, result.output
    names = [line.split("\t")[0] for line in result.stdout.strip().splitlines()]
    assert names == ["eu-central-1", "eu-south-2", "eu-west-2", "us-east-1"]


def test_resources_lists_what_is_tagged_in_the_profiles_region():
    result, adapter = run(["aws", "resources", "-o", "json"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == [
        {
            "region": REGION,
            "service": "lambda",
            "type": "function",
            "name": "rotate-keys",
            "account_id": ACCOUNT,
            "arn": FUNCTION_ARN,
            "tags": {"environment": "dev", "application": "keys"},
        },
        {
            "region": None,
            "service": "s3",
            "type": None,
            "name": "example-logs",
            "account_id": None,
            "arn": BUCKET_ARN,
            "tags": {"environment": "dev"},
        },
    ]
    assert [urlsplit(request.url).netloc for request in adapter.requests] == [
        f"tagging.{REGION}.amazonaws.com"
    ]


def test_resources_show_their_tags_on_one_line():
    result, _adapter = run(["aws", "resources", "-o", "tsv"])
    # tsv is the rows alone, for a script to cut.
    function, _bucket = result.stdout.strip().splitlines()
    assert function.split("\t") == [
        REGION,
        "lambda",
        "function",
        "rotate-keys",
        "environment=dev, application=keys",
        FUNCTION_ARN,
    ]
    table, _adapter = run(["aws", "resources"])
    assert "rotate-keys" in table.stdout
    headed, _adapter = run(["aws", "resources", "-o", "csv"])
    assert headed.stdout.splitlines()[0] == "REGION,SERVICE,TYPE,NAME,TAGS,ARN"


def test_resources_are_narrowed_by_type_and_tag():
    args = ["aws", "resources", "-t", "s3", "--tag", "environment=dev", "--tag", "owner"]
    result, adapter = run([*args, "-o", "json"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == []
    assert json_body(adapter.requests[0]) == {
        "ResourcesPerPage": 100,
        "ResourceTypeFilters": ["s3"],
        "TagFilters": [{"Key": "environment", "Values": ["dev"]}, {"Key": "owner", "Values": []}],
    }


def test_resources_in_every_region_sweeps_those_the_account_may_use():
    result, adapter = run(["aws", "resources", "--all-regions", "-o", "json"])
    assert result.exit_code == 0, result.output
    # In the regions' order, whichever answered first.
    assert [item["name"] for item in json.loads(result.stdout)] == [
        "rotate-keys",
        "example-logs",
        "deploy",
    ]
    asked = sorted(urlsplit(request.url).netloc for request in adapter.requests)
    assert asked == sorted(
        ["account.us-east-1.amazonaws.com", *(f"tagging.{name}.amazonaws.com" for name in USABLE)]
    )


def test_one_region_and_every_region_cannot_both_be_asked_for():
    result, adapter = run(["aws", "resources", "--all-regions", "--region", REGION], cli=no_aws_cli)
    assert result.exit_code == 2
    assert "give --region or --all-regions, not both" in usage_error(result)
    assert adapter.requests == []


def test_a_filter_that_cannot_be_one_never_reaches_the_aws_cli():
    for args in (["--tag", "=dev"], ["--type", "Not A Type"]):
        result, adapter = run(["aws", "resources", *args], cli=no_aws_cli)
        assert isinstance(result.exception, InputError), args
        assert adapter.requests == []


def test_a_region_that_refuses_ends_a_sweep_and_is_named():
    account = FakeAccount()

    def handler(request):
        if urlsplit(request.url).netloc.startswith("tagging.eu-south-2."):
            return refusal("AccessDeniedException", "a service control policy denies it", 403)
        return account(request)

    result, _adapter = run(["aws", "resources", "--all-regions"], account=handler)
    assert isinstance(result.exception, ApiError)
    assert "AWS Resource Groups Tagging in eu-south-2: HTTP 403" in str(result.exception)
