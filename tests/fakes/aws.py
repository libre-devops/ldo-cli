"""AWS: the AWS CLI's replies, and an account that answers STS."""

import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

from typer.testing import CliRunner

from fakes.http import fake_session, form_body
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

runner = CliRunner()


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
    """An AWS account that says who signed a request, and nothing else."""

    def __init__(self, arn: str = ROLE_ARN, user_id: str = "AROAEXAMPLE:ana@example.com"):
        self.arn = arn
        self.user_id = user_id
        self.requests: list = []

    def __call__(self, request):
        self.requests.append(request)
        host = urlsplit(request.url).netloc
        action = form_body(request).get("Action")
        if host.startswith("sts.") and action == "GetCallerIdentity":
            return (200, identity_reply(self.arn, self.user_id))
        raise AssertionError(f"unexpected request {request.method} {request.url} {action}")


def identity_reply(arn: str, user_id: str = "AIDAEXAMPLE", account: str = ACCOUNT) -> dict:
    """What STS answers ``GetCallerIdentity`` with, asked for JSON."""
    return {
        "GetCallerIdentityResponse": {
            "GetCallerIdentityResult": {"Account": account, "Arn": arn, "UserId": user_id},
            "ResponseMetadata": {"RequestId": "11111111-2222-3333-4444-555555555555"},
        }
    }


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
