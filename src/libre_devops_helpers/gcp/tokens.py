"""A Google access token, from where a person or a pipeline already holds one.

There is no key file here, and nothing is kept. On a person's machine the token is
gcloud's own, for the account gcloud is signed in as. In a pipeline it is the short-lived
one that workload identity federation gives for the pipeline's own OIDC token: handed over
in ``GOOGLE_OAUTH_ACCESS_TOKEN``, the variable Terraform's provider reads too, or asked of
gcloud once the federation's credential file is set for it.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Mapping

from libre_devops_helpers.core.errors import AuthError
from libre_devops_helpers.gcp.process import (
    SIGN_IN_HINT,
    GcloudError,
    GcloudRunner,
    missing_configuration,
    signed_out,
)

# The variables an access token is read from, the first that is set winning: Terraform's,
# then gcloud's own.
TOKEN_ENV = ("GOOGLE_OAUTH_ACCESS_TOKEN", "CLOUDSDK_AUTH_ACCESS_TOKEN")
# gcloud gives the token it holds until that has five minutes left, so one it has just
# given is good for at least this long.
REUSE_SECONDS = 240.0

TokenSource = Callable[[], str]


class EnvironmentToken:
    """The access token the environment holds, as a pipeline sets one."""

    def __init__(self, environ: Mapping[str, str]) -> None:
        self._environ = environ

    @property
    def available(self) -> bool:
        """Whether the environment holds a token."""
        return bool(self._found())

    def __call__(self) -> str:
        """The token, or an AuthError when the environment holds none."""
        token = self._found()
        if not token:
            raise AuthError(
                "the environment holds no Google access token",
                hint=f"set {TOKEN_ENV[0]}, or sign gcloud in with 'gcloud auth login'",
            )
        return token

    def _found(self) -> str:
        for name in TOKEN_ENV:
            value = self._environ.get(name, "").strip()
            if value:
                return value
        return ""


class GcloudToken:
    """The access token of the account gcloud is signed in as, in ``configuration`` (None:
    the one gcloud has active)."""

    def __init__(
        self, runner: GcloudRunner | None = None, configuration: str | None = None
    ) -> None:
        self._runner = runner or GcloudRunner()
        self._configuration = configuration

    def __call__(self) -> str:
        """The token, asked of gcloud, or an AuthError when gcloud is not signed in."""
        args = ["auth", "print-access-token"]
        if self._configuration:
            args += ["--configuration", self._configuration]
        try:
            token = self._runner.run(*args).strip()
        except GcloudError as exc:
            # A configuration gcloud does not have is also one with no account: say the first.
            if signed_out(str(exc)) and not missing_configuration(str(exc)):
                raise AuthError(self._signed_out(), hint=SIGN_IN_HINT) from None
            raise
        if not token:
            raise AuthError("gcloud gave no access token", hint=SIGN_IN_HINT)
        return token

    def _signed_out(self) -> str:
        where = f" in the configuration {self._configuration}" if self._configuration else ""
        return f"gcloud is not signed in{where}"


class CachingToken:
    """Wraps a source and reuses its token for a few minutes.

    Asking gcloud starts a process, and a slow one, so it is asked once and not for every
    request. The token is held in memory only. It is safe to share between threads.
    """

    def __init__(
        self,
        source: TokenSource,
        *,
        reuse: float = REUSE_SECONDS,
        now: Callable[[], float] = time.monotonic,
    ) -> None:
        self._source = source
        self._reuse = reuse
        self._now = now
        self._lock = threading.Lock()
        self._held: tuple[str, float] | None = None

    def __call__(self) -> str:
        """The held token, or a new one when none is held or it has been held long enough."""
        with self._lock:
            if self._held is None or self._now() - self._held[1] >= self._reuse:
                self._held = (self._source(), self._now())
            return self._held[0]

    def refresh(self) -> None:
        """Drop the held token, so that the next request fetches a new one."""
        with self._lock:
            self._held = None


def token_for(
    configuration: str | None, environ: Mapping[str, str], runner: GcloudRunner | None = None
) -> CachingToken:
    """Where a command's token comes from: gcloud's ``configuration`` when one is named,
    else the environment's token when it holds one, else gcloud's active configuration."""
    environment = EnvironmentToken(environ)
    if configuration is None and environment.available:
        return CachingToken(environment)
    return CachingToken(GcloudToken(runner, configuration))
