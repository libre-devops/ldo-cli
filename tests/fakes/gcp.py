"""Google Cloud: gcloud's replies, and a Google that says who a token is for and which
projects it can read."""

from collections.abc import Callable
from urllib.parse import parse_qs, urlsplit

from typer.testing import CliRunner

from fakes.http import fake_session
from fakes.process import FakeRunner

# Invented: they are nobody's.
TOKEN = "access-token-example"
EMAIL = "ana@example.test"
SUBJECT = "100000000000000000001"
SERVICE_ACCOUNT = "deploy@my-project-123.iam.gserviceaccount.com"
PROJECT = "my-project-123"
NUMBER = "415104041262"
ORGANISATION = "organizations/123456789012"
SCOPES = "email https://www.googleapis.com/auth/cloud-platform openid"
ENV = {"GOOGLE_OAUTH_ACCESS_TOKEN": TOKEN}
NO_CONFIGURATION = (
    "WARNING: Could not open the configuration file: "
    "[/home/ana/.config/gcloud/configurations/config_{name}].\n"
)
SIGNED_OUT = (
    "ERROR: (gcloud.auth.print-access-token) You do not currently have an active account "
    "selected.\nPlease run:\n\n  $ gcloud auth login\n\nto obtain new credentials.\n"
)

runner = CliRunner()


def gcloud_runner(respond: Callable[[list[str]], tuple[int, str, str]]):
    """A GcloudRunner over a FakeRunner, returned with the fake for its call log."""
    from libre_devops_helpers.gcp import GcloudRunner

    fake = FakeRunner(respond)
    return GcloudRunner("gcloud", runner=fake), fake


def no_gcloud(args: list[str]) -> tuple[int, str, str]:
    """For a run that must not reach gcloud at all."""
    raise AssertionError(f"unexpected gcloud call: {args}")


class FakeGcloud:
    """Enough of gcloud to sign in with: its configurations, each with a project or none.

    ``signed_in`` False makes it refuse a token the way it does with no account. A
    configuration it does not have has no account either, and it says both, as the real
    one does.
    """

    def __init__(self, configurations: dict[str, str | None] | None = None, signed_in: bool = True):
        self.configurations = {"default": PROJECT} if configurations is None else configurations
        self.signed_in = signed_in
        self.calls: list[list[str]] = []

    def __call__(self, args: list[str]) -> tuple[int, str, str]:
        self.calls.append(args)
        named = "--configuration" in args
        name = args[args.index("--configuration") + 1] if named else "default"
        warning = "" if name in self.configurations else NO_CONFIGURATION.format(name=name)
        if args[:3] == ["config", "get-value", "project"]:
            project = self.configurations.get(name)
            return (0, f"{project}\n", warning) if project else (0, "", f"{warning}(unset)\n")
        if args[:2] == ["auth", "print-access-token"]:
            if warning or not self.signed_in:
                return (1, "", warning + SIGNED_OUT)
            return (0, f"{TOKEN}\n", "")
        raise AssertionError(f"unexpected gcloud call: {args}")


def project(
    project_id: str = PROJECT,
    number: str = NUMBER,
    *,
    name: str = "My project",
    parent: str | None = ORGANISATION,
    state: str = "ACTIVE",
    labels: dict[str, str] | None = None,
) -> dict:
    """A project as Cloud Resource Manager gives one."""
    data = {
        "name": f"projects/{number}",
        "projectId": project_id,
        "state": state,
        "displayName": name,
        "createTime": "2026-01-02T03:04:05.678Z",
        "etag": 'W/"0a1b"',
    }
    if parent:
        data["parent"] = parent
    if labels:
        data["labels"] = labels
    return data


def projects() -> list[dict]:
    """The projects the account can read: one in use, with labels, and one on its way out."""
    return [
        project(labels={"environment": "dev", "managed_by": "terraform"}),
        project(
            "old-project-456", "415104041263", name="Old", parent=None, state="DELETE_REQUESTED"
        ),
    ]


def refused(status: int, name: str, message: str) -> tuple[int, dict]:
    """An error as Google's APIs send one."""
    return (status, {"error": {"code": status, "message": message, "status": name}})


class FakeGoogle:
    """Google's sign-in and Cloud Resource Manager, for whoever sends ``TOKEN``.

    ``page`` is how many projects one reply holds (None: all of them), so a test can make
    it answer in pages.
    """

    def __init__(
        self,
        email: str = EMAIL,
        *,
        listed: list[dict] | None = None,
        page: int | None = None,
    ):
        self.email = email
        self.projects = projects() if listed is None else listed
        self.page = page
        self.requests: list = []

    def __call__(self, request):
        self.requests.append(request)
        parts = urlsplit(request.url)
        if request.headers.get("Authorization") != f"Bearer {TOKEN}":
            return refused(
                401, "UNAUTHENTICATED", "Request had invalid authentication credentials."
            )
        if (parts.netloc, parts.path) == ("oauth2.googleapis.com", "/tokeninfo"):
            return (200, token_info(self.email))
        if parts.netloc == "cloudresourcemanager.googleapis.com":
            return self._resource_manager(parts.path, parse_qs(parts.query))
        raise AssertionError(f"unexpected request {request.method} {request.url}")

    def _resource_manager(self, path: str, query: dict[str, list[str]]):
        if path == "/v3/projects:search":
            start = int(query.get("pageToken", ["0"])[0])
            end = start + (self.page or len(self.projects))
            reply: dict = {"projects": self.projects[start:end]}
            if end < len(self.projects):
                reply["nextPageToken"] = str(end)
            return (200, reply)
        wanted = path.removeprefix("/v3/projects/")
        for item in self.projects:
            if wanted in (item["projectId"], item["name"].removeprefix("projects/")):
                return (200, item)
        return refused(
            403,
            "PERMISSION_DENIED",
            f"Permission 'resourcemanager.projects.get' denied on resource "
            f"'//cloudresourcemanager.googleapis.com/projects/{wanted}' (or it may not exist).",
        )


def token_info(email: str = EMAIL, *, scope: str = SCOPES) -> dict:
    """What Google says of a token: numbers as text, and an email only when it has one."""
    data = {"azp": "client-id-example", "scope": scope, "exp": "1798646593", "expires_in": "1516"}
    if email:
        data.update({"sub": SUBJECT, "email": email, "email_verified": "true"})
    return data


def run(args, *, google=None, cli=None, environ=None):
    """Run a command against ``google`` (a FakeGoogle unless given), with ``cli`` (a
    FakeGcloud unless given) as gcloud. Returns the result and the HTTP adapter, whose
    ``requests`` are what was sent."""
    from libre_devops_helpers.cli import app
    from libre_devops_helpers.cli.runtime import Runtime

    session, adapter = fake_session(google or FakeGoogle())
    obj = Runtime(
        config_path=None,
        gcloud_runner=gcloud_runner(cli or FakeGcloud())[0],
        session=session,
        environ=environ or {},
    )
    return runner.invoke(app, args, obj=obj), adapter
