"""AWS: the AWS CLI's replies, and an account that says who is asking, which regions it may
use, what is tagged in them, and what roles and OIDC providers it has."""

import json
import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from urllib.parse import quote, urlsplit

from typer.testing import CliRunner

from fakes.http import fake_session, form_body, json_body
from fakes.process import FakeRunner

# The examples AWS publishes: they sign nothing real.
ACCOUNT = "123456789012"
ACCESS_KEY = "AKIDEXAMPLE"
SECRET_KEY = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
SESSION_TOKEN = "session-token-example"
REGION = "eu-west-2"
ROOT_ARN = f"arn:aws:iam::{ACCOUNT}:root"
USER_ARN = f"arn:aws:iam::{ACCOUNT}:user/people/ana"
ROLE_ARN = f"arn:aws:sts::{ACCOUNT}:assumed-role/AWSReservedSSO_ReadOnly_0a1b/ana@example.com"
ENV = {"AWS_ACCESS_KEY_ID": ACCESS_KEY, "AWS_SECRET_ACCESS_KEY": SECRET_KEY}
NO_PROFILE = "\naws: [ERROR]: The config profile ({name}) could not be found\n"
SIGNED_OUT = (
    "\naws: [ERROR]: Unable to retrieve credentials: Your session has expired. Please "
    "reauthenticate using 'aws login'.\n"
)

# Regions as an account holds them: most on from the start, one opted in to, one not, and
# one on its way.
REGIONS = {
    "eu-central-1": "ENABLED_BY_DEFAULT",
    REGION: "ENABLED_BY_DEFAULT",
    "us-east-1": "ENABLED_BY_DEFAULT",
    "eu-south-2": "ENABLED",
    "ap-east-1": "DISABLED",
    "me-south-1": "ENABLING",
}
USABLE = ["eu-central-1", REGION, "us-east-1", "eu-south-2"]
FUNCTION_ARN = f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:rotate-keys"
BUCKET_ARN = "arn:aws:s3:::example-logs"
DEPLOY_ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/deploy"
GITHUB = "token.actions.githubusercontent.com"
GITHUB_ARN = f"arn:aws:iam::{ACCOUNT}:oidc-provider/{GITHUB}"
TERRAFORM_ARN = f"arn:aws:iam::{ACCOUNT}:oidc-provider/app.terraform.io"
GITLAB_ARN = f"arn:aws:iam::{ACCOUNT}:oidc-provider/gitlab.com"
# 2026-01-01 at midnight UTC, as IAM writes a time when it answers in JSON.
CREATED = 1767225600.0
IAM_SCOPE = "/us-east-1/iam/aws4_request"

runner = CliRunner()


def tagged(arn: str, **tags: str) -> dict:
    """A resource as the tagging API lists one."""
    return {"ResourceARN": arn, "Tags": [{"Key": key, "Value": tags[key]} for key in tags]}


def resources() -> dict[str, list[dict]]:
    """What is tagged in each region. The role is listed where the services with no region
    are: us-east-1."""
    return {
        REGION: [
            tagged(FUNCTION_ARN, environment="dev", application="keys"),
            tagged(BUCKET_ARN, environment="dev"),
        ],
        "us-east-1": [tagged(DEPLOY_ROLE_ARN, environment="prd")],
    }


def trust_policy(principal, action="sts:AssumeRole", effect="Allow", **conditions) -> dict:
    """A trust policy of one statement: ``principal`` may do ``action``, under ``conditions``
    (an operator, then what it asks of each key)."""
    statement = {"Effect": effect, "Principal": principal, "Action": action}
    if conditions:
        statement["Condition"] = conditions
    return {"Version": "2012-10-17", "Statement": [statement]}


def from_github(**conditions) -> dict:
    """A trust policy that lets GitHub's identities in, under ``conditions``."""
    return trust_policy({"Federated": GITHUB_ARN}, "sts:AssumeRoleWithWebIdentity", **conditions)


def role(name: str, policy: dict, *, path: str = "/", description: str = "") -> dict:
    """A role as IAM lists one, its trust policy percent-encoded as IAM sends it."""
    listed = {
        "RoleName": name,
        "Path": path,
        "Arn": f"arn:aws:iam::{ACCOUNT}:role{path}{name}",
        "RoleId": f"AROA{name.upper().replace('-', '')}",
        "CreateDate": CREATED,
        "MaxSessionDuration": 3600,
        "AssumeRolePolicyDocument": quote(json.dumps(policy), safe=""),
    }
    if description:
        listed["Description"] = description
    return listed


def iam_roles() -> list[dict]:
    """Roles as an account holds them: one GitHub deploys through, from one repository, one
    that takes anyone GitHub signs in, a service's own, one for the account's own people,
    and one left trusting a provider the account no longer has."""
    audience = {f"{GITHUB}:aud": "sts.amazonaws.com"}
    return [
        role(
            "deploy",
            from_github(
                StringEquals=audience, StringLike={f"{GITHUB}:sub": "repo:example/infra:*"}
            ),
            description="Deploys from the infra repository",
        ),
        role("anyone-from-github", from_github(StringEquals=audience)),
        role(
            "AWSServiceRoleForSupport",
            trust_policy({"Service": "support.amazonaws.com"}),
            path="/aws-service-role/support.amazonaws.com/",
        ),
        role("audit", trust_policy({"AWS": ROOT_ARN}), path="/people/"),
        role(
            "old-pipeline",
            trust_policy(
                {"Federated": GITLAB_ARN},
                "sts:AssumeRoleWithWebIdentity",
                StringEquals={"gitlab.com:sub": "project_path:example/infra:ref_type:branch"},
            ),
        ),
    ]


def oidc_providers() -> dict[str, dict]:
    """OIDC providers as an account holds them, by ARN: GitHub's, which roles trust, and
    one that none does."""
    return {
        GITHUB_ARN: {
            "Url": GITHUB,
            "ClientIDList": ["sts.amazonaws.com"],
            "ThumbprintList": ["1b511abead59c6ce207077c0bf0e0043b1382612"],
            "CreateDate": CREATED,
            "Tags": [{"Key": "managed_by", "Value": "terraform"}],
        },
        TERRAFORM_ARN: {
            "Url": "app.terraform.io",
            "ClientIDList": ["aws.workload.identity"],
            "ThumbprintList": [],
            "CreateDate": CREATED,
            "Tags": [],
        },
    }


def exported(*, token: str = SESSION_TOKEN, lasts: timedelta | None = timedelta(hours=1)) -> dict:
    """Credentials as ``aws configure export-credentials --format process`` prints them."""
    data = {"Version": 1, "AccessKeyId": ACCESS_KEY, "SecretAccessKey": SECRET_KEY}
    if token:
        data["SessionToken"] = token
    if lasts is not None:
        data["Expiration"] = (datetime.now(UTC) + lasts).isoformat(timespec="seconds")
    return data


def aws_runner(respond: Callable[[list[str]], tuple[int, str, str]]):
    """An AwsCliRunner over a FakeRunner, returned with the fake for its call log."""
    from libre_devops_helpers.aws import AwsCliRunner

    fake = FakeRunner(respond)
    return AwsCliRunner("aws", runner=fake), fake


def no_aws_cli(args: list[str]) -> tuple[int, str, str]:
    """For a run that must not reach the AWS CLI at all."""
    raise AssertionError(f"unexpected aws call: {args}")


class FakeAwsCli:
    """Enough of the AWS CLI to sign in with: its profiles, each with a region or none.

    ``signed_in`` False makes it refuse credentials the way it does when its sign-in has run
    out. A profile it does not have is refused as the real one refuses it.
    """

    def __init__(self, profiles: dict[str, str | None] | None = None, signed_in: bool = True):
        self.profiles = {"default": REGION} if profiles is None else profiles
        self.signed_in = signed_in
        self.calls: list[list[str]] = []

    def __call__(self, args: list[str]) -> tuple[int, str, str]:
        self.calls.append(args)
        name = args[args.index("--profile") + 1] if "--profile" in args else "default"
        if name not in self.profiles:
            return (255, "", NO_PROFILE.format(name=name))
        if args[:3] == ["configure", "get", "region"]:
            region = self.profiles[name]
            return (0, f"{region}\n", "") if region else (1, "", "")
        if args[:2] == ["configure", "export-credentials"]:
            if not self.signed_in:
                return (253, "", SIGNED_OUT)
            return (0, json.dumps(exported()), "")
        raise AssertionError(f"unexpected aws call: {args}")


class FakeAccount:
    """An AWS account: who signed a request, its regions, and what is tagged in each.

    ``page`` is how many regions or resources one reply holds (None: all of them), so a
    test can make it answer in pages.
    """

    def __init__(
        self,
        arn: str = ROLE_ARN,
        user_id: str = "AROAEXAMPLE:ana@example.com",
        *,
        regions: dict[str, str] | None = None,
        tagged_resources: dict[str, list[dict]] | None = None,
        roles: list[dict] | None = None,
        providers: dict[str, dict] | None = None,
        page: int | None = None,
    ):
        self.arn = arn
        self.user_id = user_id
        self.regions = dict(REGIONS) if regions is None else regions
        self.resources = resources() if tagged_resources is None else tagged_resources
        self.roles = iam_roles() if roles is None else roles
        self.providers = oidc_providers() if providers is None else providers
        self.page = page
        self.requests: list = []

    def __call__(self, request):
        self.requests.append(request)
        parts = urlsplit(request.url)
        service, region = parts.netloc.split(".")[:2]
        if service == "iam":
            return self._iam(request)
        if service == "sts" and form_body(request).get("Action") == "GetCallerIdentity":
            return (200, identity_reply(self.arn, self.user_id))
        if service == "account" and parts.path == "/listRegions":
            return (200, self._regions(region, json_body(request)))
        target = request.headers.get("X-Amz-Target", "")
        if service == "tagging" and target == "ResourceGroupsTaggingAPI_20170126.GetResources":
            return (200, self._resources(region, json_body(request)))
        raise AssertionError(f"unexpected request {request.method} {request.url} {target}")

    def _regions(self, region: str, asked: dict) -> dict:
        assert region == "us-east-1", "the account API has one address, in us-east-1"
        assert 1 <= asked["MaxResults"] <= 50
        listed = [
            {"RegionName": name, "RegionOptStatus": self.regions[name]} for name in self.regions
        ]
        shown, token = self._page(listed, asked.get("NextToken", ""))
        return {"Regions": shown, "NextToken": token or None}

    def _resources(self, region: str, asked: dict) -> dict:
        assert 1 <= asked["ResourcesPerPage"] <= 100
        found = [item for item in self.resources.get(region, []) if _wanted(item, asked)]
        shown, token = self._page(found, asked.get("PaginationToken", ""))
        return {"ResourceTagMappingList": shown, "PaginationToken": token}

    def _iam(self, request) -> tuple[int, dict]:
        assert request.url == "https://iam.amazonaws.com/", "IAM has one address"
        assert IAM_SCOPE in request.headers["Authorization"], "and is signed for us-east-1"
        asked = form_body(request)
        action = asked["Action"]
        if action == "ListRoles":
            result = self._roles(asked)
        elif action == "ListOpenIDConnectProviders":
            result = {"OpenIDConnectProviderList": [{"Arn": arn} for arn in self.providers]}
        elif action == "GetOpenIDConnectProvider":
            arn = asked["OpenIDConnectProviderArn"]
            if arn not in self.providers:
                missing = f"OpenIDConnect Provider not found for arn {arn}"
                return (404, error_reply("NoSuchEntity", missing))
            result = self.providers[arn]
        else:
            raise AssertionError(f"unexpected IAM action {action}")
        return (200, iam_reply(action, result))

    def _roles(self, asked: dict) -> dict:
        assert 1 <= int(asked["MaxItems"]) <= 1000
        under = [item for item in self.roles if item["Path"].startswith(asked["PathPrefix"])]
        shown, token = self._page(under, asked.get("Marker", ""))
        return {"Roles": shown, "IsTruncated": bool(token), "Marker": token or None}

    def _page(self, items: list, token: str) -> tuple[list, str]:
        """The items from where ``token`` says, and the token for the rest ("": no more)."""
        start = int(token or 0)
        end = start + (self.page or len(items))
        return items[start:end], str(end) if end < len(items) else ""


def _wanted(item: dict, asked: dict) -> bool:
    """Whether a resource passes the type and tag filters a request gave."""
    _arn, _partition, service, _region, _account, resource = item["ResourceARN"].split(":", 5)
    types = asked.get("ResourceTypeFilters")
    if types and not any(_is_type(service, resource, wanted) for wanted in types):
        return False
    tags = {tag["Key"]: tag["Value"] for tag in item["Tags"]}
    for wanted in asked.get("TagFilters", []):
        if wanted["Key"] not in tags:
            return False
        if wanted["Values"] and tags[wanted["Key"]] not in wanted["Values"]:
            return False
    return True


def _is_type(service: str, resource: str, wanted: str) -> bool:
    name, _, kind = wanted.partition(":")
    return name == service and (not kind or re.split("[/:]", resource)[0] == kind)


def identity_reply(arn: str, user_id: str = "AIDAEXAMPLE", account: str = ACCOUNT) -> dict:
    """What STS answers ``GetCallerIdentity`` with, asked for JSON."""
    return {
        "GetCallerIdentityResponse": {
            "GetCallerIdentityResult": {"Account": account, "Arn": arn, "UserId": user_id},
            "ResponseMetadata": {"RequestId": "11111111-2222-3333-4444-555555555555"},
        }
    }


def iam_reply(action: str, result: dict) -> dict:
    """What IAM answers ``action`` with, asked for JSON."""
    return {
        f"{action}Response": {
            f"{action}Result": result,
            "ResponseMetadata": {"RequestId": "11111111-2222-3333-4444-555555555555"},
        }
    }


def refusal(code: str, message: str, status: int = 400) -> tuple[int, dict, dict]:
    """An error as the newer APIs send one: named in a header, with why in the body."""
    return (status, {"message": message}, {"x-amzn-ErrorType": code, "x-amzn-RequestId": "r-1"})


def error_reply(code: str, message: str) -> dict:
    """An error as STS and IAM send one, asked for JSON."""
    return {
        "Error": {"Code": code, "Message": message, "Type": "Sender"},
        "RequestId": "99999999-2222-3333-4444-555555555555",
    }


def run(args, *, account=None, cli=None, environ=None):
    """Run a command against ``account`` (a FakeAccount unless given), with ``cli`` (a
    FakeAwsCli unless given) as the AWS CLI. Returns the result and the HTTP adapter, whose
    ``requests`` are what was sent."""
    from libre_devops_helpers.cli import app
    from libre_devops_helpers.cli.runtime import Runtime

    session, adapter = fake_session(account or FakeAccount())
    obj = Runtime(
        config_path=None,
        aws_runner=aws_runner(cli or FakeAwsCli())[0],
        session=session,
        environ=environ or {},
    )
    return runner.invoke(app, args, obj=obj), adapter
