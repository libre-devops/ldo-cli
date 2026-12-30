"""The Google Cloud CLI as a subprocess: ``gcloud``'s own error shapes and what to do
about them.

Used for the sign-in gcloud already holds (``gcp.tokens``) and for the project its
configuration names (``gcp.profiles``). The subprocess handling itself is core's
``CommandRunner``; this adds what is particular to ``gcloud``.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping

from libre_devops_helpers.core import network
from libre_devops_helpers.core.errors import CommandError
from libre_devops_helpers.core.process import CommandRunner, Runner

INSTALL_HINT = "install the Google Cloud CLI: https://cloud.google.com/sdk/docs/install"
SIGN_IN_HINT = "sign gcloud in again: 'gcloud auth login'"
# gcloud reads certificates to trust from here, and not from where requests does.
CA_BUNDLE_ENV = "CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE"
# gcloud begins each line it writes about a failure with one of these.
_PREFIX = re.compile(r"^(ERROR|WARNING): (\(gcloud[\w.-]*\) )?")
_NO_CONFIGURATION = re.compile(
    r"Could not open the configuration file: \[[^\]]*config_(?P<name>[^\]/\\]+)\]"
)
# How gcloud says that it holds no sign-in it can use, in its different wordings.
_SIGNED_OUT = (
    "do not currently have an active account",
    "gcloud auth login",
    "reauthentication",
    "problem refreshing your current auth tokens",
    "invalid_grant",
)


class GcloudError(CommandError):
    """The Google Cloud CLI is missing, or a command it ran failed."""


class GcloudRunner(CommandRunner):
    """Runs ``gcloud`` commands and checks their exit codes."""

    error_type = GcloudError

    def __init__(self, executable: str | None = None, *, runner: Runner | None = None) -> None:
        options = {"runner": runner} if runner is not None else {}
        super().__init__("gcloud", executable, install_hint=INSTALL_HINT, **options)

    def run(
        self, *args: str, interactive: bool = False, env: Mapping[str, str] | None = None
    ) -> str:
        """Run ``gcloud`` on the same network as ldo: its proxy and, unless gcloud is
        already told which certificates to trust, its CA bundle (see ``core.network``). It
        is never left waiting for an answer nobody is there to give."""
        return super().run(*args, interactive=interactive, env={**network_env(), **(env or {})})

    def clean_stderr(self, stderr: str | None) -> str:
        """gcloud's stderr as the error itself, on one line."""
        return clean_stderr(stderr)

    def hint_for(self, detail: str) -> str | None:
        """What to do about a gcloud error, when it is one of the known ones."""
        return hint_for(detail)


def network_env(environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """What gcloud needs in its environment to follow ldo's proxy and trust what it trusts."""
    env = dict(network.subprocess_env())
    bundle = env.get("REQUESTS_CA_BUNDLE")
    if bundle and not (os.environ if environ is None else environ).get(CA_BUNDLE_ENV):
        env[CA_BUNDLE_ENV] = bundle
    env["CLOUDSDK_CORE_DISABLE_PROMPTS"] = "1"
    return env


def clean_stderr(stderr: str | None) -> str:
    """The error message from ``gcloud`` stderr, without the prefix it gives each line."""
    lines = [_PREFIX.sub("", raw.strip()) for raw in (stderr or "").splitlines()]
    return " ".join(line for line in lines if line)[:1000]


def missing_configuration(message: str) -> str | None:
    """The name of the configuration a ``gcloud`` error says it does not have, or None."""
    found = _NO_CONFIGURATION.search(message)
    return found["name"] if found else None


def signed_out(message: str) -> bool:
    """True when a ``gcloud`` error means it holds no sign-in it can use."""
    lowered = message.lower()
    return any(wording in lowered for wording in _SIGNED_OUT)


def hint_for(detail: str) -> str | None:
    """A next step for a failed ``gcloud`` command, when the message points to one."""
    missing = missing_configuration(detail)
    if missing:
        return (
            f"gcloud has no configuration called {missing}: "
            "'gcloud config configurations list' lists the ones it has"
        )
    if signed_out(detail):
        return SIGN_IN_HINT
    return None
