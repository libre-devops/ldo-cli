import json
from urllib.parse import urlsplit

from fakes.aws import (
    ACCOUNT,
    BUCKET_ARN,
    ENV,
    FUNCTION_ARN,
    GITHUB,
    GITHUB_ARN,
    GITLAB_ARN,
    REGION,
    REGIONS,
    ROLE_ARN,
    ROOT_ARN,
    TERRAFORM_ARN,
    USABLE,
    FakeAccount,
    FakeAwsCli,
    error_reply,
    from_github,
    no_aws_cli,
    refusal,
    role,
    run,
    trust_policy,
)
from fakes.http import form_body, json_body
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


def test_roles_lists_each_with_who_it_trusts():
    result, adapter = run(["aws", "roles"])
    assert result.exit_code == 0, result.output
    lines = result.stdout.splitlines()
    assert lines[0].split() == ["NAME", "PATH", "TRUSTED", "BY", "MAX", "SESSION", "CREATED"]
    assert lines[2].split() == ["deploy", "/", GITHUB_ARN, "1h", "00m", "2026-01-01"]
    assert "support.amazonaws.com" in lines[4]
    assert len(lines) == 7
    assert [request.url for request in adapter.requests] == ["https://iam.amazonaws.com/"]
    assert result.stderr == ""


def test_roles_under_a_path_are_all_that_is_asked_for():
    result, adapter = run(["aws", "roles", "--path", "/people/", "-o", "tsv"])
    assert result.stdout.splitlines() == [f"audit\t/people/\t{ROOT_ARN}\t1h 00m\t2026-01-01"]
    assert form_body(adapter.requests[0])["PathPrefix"] == "/people/"


def test_roles_as_json_hold_each_statement_of_the_trust_policy_whole():
    result, _adapter = run(["aws", "roles", "-o", "json"])
    found = {item["name"]: item for item in json.loads(result.stdout)}
    assert found["deploy"] == {
        "name": "deploy",
        "path": "/",
        "arn": f"arn:aws:iam::{ACCOUNT}:role/deploy",
        "id": "AROADEPLOY",
        "description": "Deploys from the infra repository",
        "created": "2026-01-01T00:00:00+00:00",
        "max_session_seconds": 3600,
        "service_linked": False,
        "trusted_by": [{"kind": "Federated", "value": GITHUB_ARN}],
        "trust": [
            {
                "effect": "Allow",
                "principals": [{"kind": "Federated", "value": GITHUB_ARN}],
                "actions": ["sts:AssumeRoleWithWebIdentity"],
                "conditions": [
                    {
                        "operator": "StringEquals",
                        "key": f"{GITHUB}:aud",
                        "values": ["sts.amazonaws.com"],
                    },
                    {
                        "operator": "StringLike",
                        "key": f"{GITHUB}:sub",
                        "values": ["repo:example/infra:*"],
                    },
                ],
                "negated": False,
            }
        ],
    }
    assert found["AWSServiceRoleForSupport"]["service_linked"] is True
    assert found["audit"]["description"] is None


def test_a_role_that_says_little_and_one_open_to_anyone_are_still_shown():
    bare = {"RoleName": "bare", "Path": "/"}
    account = FakeAccount(roles=[bare, role("open", trust_policy("*"))])
    result, _adapter = run(["aws", "roles", "-o", "csv"], account=account)
    assert result.stdout.splitlines()[1:] == ["bare,/,,,", "open,/,anyone,1h 00m,2026-01-01"]
    as_json, _adapter = run(["aws", "roles", "-o", "json"], account=account)
    first = json.loads(as_json.stdout)[0]
    assert (first["created"], first["max_session_seconds"], first["trust"]) == (None, None, [])


def test_roles_says_when_a_trust_policy_holds_more_than_the_table_shows():
    negated = {"Statement": [{"Effect": "Allow", "NotPrincipal": {"AWS": ROOT_ARN}, "Action": "*"}]}
    result, _adapter = run(["aws", "roles"], account=FakeAccount(roles=[role("odd", negated)]))
    assert result.exit_code == 0, result.output
    assert "odd: its trust policy allows by leaving out" in result.stderr.replace("\n", " ")
    as_json, _adapter = run(
        ["aws", "roles", "-o", "json"], account=FakeAccount(roles=[role("odd", negated)])
    )
    assert json.loads(as_json.stdout)[0]["trust"][0]["negated"] is True


def test_a_path_that_cannot_be_one_never_reaches_the_aws_cli():
    result, adapter = run(["aws", "roles", "--path", "people"], cli=no_aws_cli)
    assert isinstance(result.exception, InputError)
    assert adapter.requests == []


def test_oidc_lists_each_way_in_and_warns_of_the_one_open_to_anyone():
    result, adapter = run(["aws", "oidc"])
    assert result.exit_code == 0, result.output
    rows = [line.split() for line in result.stdout.splitlines()]
    assert rows[0] == ["ISSUER", "ROLE", "STATE", "SUBJECT", "AUDIENCE"]
    assert rows[2:] == [
        [GITHUB, "deploy", "limited", "repo:example/infra:*", "sts.amazonaws.com"],
        [GITHUB, "anyone-from-github", "open", "-", "sts.amazonaws.com"],
        ["app.terraform.io", "-", "unused", "-", "-"],
        [
            "gitlab.com",
            "old-pipeline",
            "missing",
            "project_path:example/infra:ref_type:branch",
            "-",
        ],
    ]
    warnings = [line for line in result.stderr.splitlines() if line]
    assert len(warnings) == 1
    assert f"anyone-from-github takes any identity {GITHUB} signs in" in warnings[0]
    assert "names no subject" in warnings[0]
    assert [form_body(request)["Action"] for request in adapter.requests] == [
        "ListRoles",
        "ListOpenIDConnectProviders",
        "GetOpenIDConnectProvider",
        "GetOpenIDConnectProvider",
    ]


def test_oidc_as_json_says_what_each_provider_and_role_take():
    result, _adapter = run(["aws", "oidc", "-o", "json"])
    found = json.loads(result.stdout)
    assert [(item["role"], item["state"], item["open"]) for item in found] == [
        ("deploy", "limited", False),
        ("anyone-from-github", "open", True),
        (None, "unused", False),
        ("old-pipeline", "missing", False),
    ]
    assert found[0] == {
        "issuer": GITHUB,
        "provider_arn": GITHUB_ARN,
        "provider_exists": True,
        "provider_audiences": ["sts.amazonaws.com"],
        "role": "deploy",
        "role_arn": f"arn:aws:iam::{ACCOUNT}:role/deploy",
        "state": "limited",
        "open": False,
        "subjects": ["repo:example/infra:*"],
        "audiences": ["sts.amazonaws.com"],
        "conditions": [
            {"operator": "StringEquals", "key": f"{GITHUB}:aud", "values": ["sts.amazonaws.com"]},
            {"operator": "StringLike", "key": f"{GITHUB}:sub", "values": ["repo:example/infra:*"]},
        ],
    }
    unused, missing = found[2], found[3]
    assert (unused["provider_arn"], unused["role_arn"]) == (TERRAFORM_ARN, None)
    assert unused["provider_audiences"] == ["aws.workload.identity"]
    assert (missing["provider_arn"], missing["provider_exists"]) == (GITLAB_ARN, False)
    assert missing["provider_audiences"] == []


def test_oidc_says_when_a_trust_policy_holds_more_than_it_reads():
    negated = {"Statement": [{"Effect": "Allow", "NotPrincipal": {"AWS": ROOT_ARN}, "Action": "*"}]}
    account = FakeAccount(
        roles=[
            role("odd", negated),
            role("fine", from_github(StringLike={f"{GITHUB}:sub": "repo:example/infra:*"})),
        ]
    )
    result, _adapter = run(["aws", "oidc", "-o", "json"], account=account)
    assert result.exit_code == 0, result.output
    warnings = [line for line in result.stderr.splitlines() if line]
    assert len(warnings) == 1
    assert "odd: its trust policy allows by leaving out" in warnings[0]
    assert "aws roles -o json" in warnings[0]
    assert [item["role"] for item in json.loads(result.stdout)] == ["fine", None]


def test_an_account_with_no_providers_and_no_roles_has_no_way_in():
    result, _adapter = run(
        ["aws", "oidc", "-o", "json"], account=FakeAccount(roles=[], providers={})
    )
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == []
    assert result.stderr == ""


def test_an_identity_that_may_not_read_iam_is_told_what_stands_in_the_way():
    def handler(request):
        return (403, error_reply("AccessDenied", "not authorized to perform: iam:ListRoles"))

    for command in ("roles", "oidc"):
        result, _adapter = run(["aws", command], account=handler)
        assert isinstance(result.exception, ApiError), command
        assert "AWS IAM in us-east-1: HTTP 403" in str(result.exception)
        assert "policies do not allow this call" in result.exception.hint
