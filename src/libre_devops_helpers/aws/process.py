"""The AWS CLI as a subprocess: ``aws``'s own error shapes and what to do about them.

Used for the sign-in the AWS CLI already holds (``aws.credentials``) and for the settings in
its config file (``aws.profiles``). The subprocess handling itself is core's
``CommandRunner``; this adds what is particular to ``aws``.
"""

from __future__ import annotations

import re
from collections.abc import Mapping

from libre_devops_helpers.core import network
from libre_devops_helpers.core.errors import CommandError
from libre_devops_helpers.core.process import CommandRunner, Runner

INSTALL_HINT = (
    "install it: https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html"
)
SIGN_IN_HINT = (
    "sign the AWS CLI in again: 'aws login', or 'aws sso login' for an IAM Identity Center profile"
)
# The AWS CLI begins what it writes about a failure with one of these.
_PREFIX = re.compile(r"^aws: \[ERROR\]: |^aws: error: ", re.I)
_NO_PROFILE = re.compile(r"The config profile \((?P<name>[^)]*)\) could not be found")
# How the AWS CLI says that it holds no sign-in it can use, in its different wordings.
_SIGNED_OUT = (
    "unable to locate credentials",
    "session has expired",
    "token has expired",
    "error loading sso token",
    "error when retrieving token from sso",
    "please reauthenticate",
    "aws login",
    "aws sso login",
)


class AwsCliError(CommandError):
    """The AWS CLI is missing, or a command it ran failed."""


class AwsCliRunner(CommandRunner):
    """Runs ``aws`` commands and checks their exit codes."""

    error_type = AwsCliError

    def __init__(self, executable: str | None = None, *, runner: Runner | None = None) -> None:
        options = {"runner": runner} if runner is not None else {}
        super().__init__("aws", executable, install_hint=INSTALL_HINT, **options)

    def run(
        self, *args: str, interactive: bool = False, env: Mapping[str, str] | None = None
    ) -> str:
        """Run ``aws`` on the same network as ldo: its proxy, and its CA bundle unless
        ``REQUESTS_CA_BUNDLE`` already names one, which the AWS CLI reads too (see
        ``core.network``)."""
        return super().run(
            *args, interactive=interactive, env={**network.subprocess_env(), **(env or {})}
        )

    def clean_stderr(self, stderr: str | None) -> str:
        """The AWS CLI's stderr as the error itself, on one line."""
        return clean_stderr(stderr)

    def hint_for(self, detail: str) -> str | None:
        """What to do about an AWS CLI error, when it is one of the known ones."""
        return hint_for(detail)


def clean_stderr(stderr: str | None) -> str:
    """The error message from ``aws`` stderr, without the prefix it gives each one."""
    lines = [_PREFIX.sub("", raw.strip()) for raw in (stderr or "").splitlines()]
    return " ".join(line for line in lines if line)[:1000]


def signed_out(message: str) -> bool:
    """True when an ``aws`` error means it holds no sign-in it can use."""
    lowered = message.lower()
    return any(wording in lowered for wording in _SIGNED_OUT)


def hint_for(detail: str) -> str | None:
    """A next step for a failed ``aws`` command, when the message points to one."""
    missing = _NO_PROFILE.search(detail)
    if missing:
        return (
            f"the AWS CLI has no profile called {missing['name']}: "
            "'aws configure list-profiles' lists the ones it has"
        )
    if signed_out(detail):
        return SIGN_IN_HINT
    return None
