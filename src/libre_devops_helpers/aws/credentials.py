"""AWS credentials: an access key, its secret, and the session token of a temporary one.

AWS takes no bearer token. Each request is signed with a secret key (``aws.signing``), so a
credential source hands out the key rather than a token. There are two sources:

- ``CliCredentials``: the sign-in the AWS CLI already holds, read with ``aws configure
  export-credentials``. Whatever the CLI can sign in with works: ``aws login``, IAM Identity
  Center (``aws sso login``), a role the profile assumes, a credential process, access keys.
- ``EnvironmentCredentials``: ``AWS_ACCESS_KEY_ID`` and ``AWS_SECRET_ACCESS_KEY`` (and
  ``AWS_SESSION_TOKEN``), as a pipeline sets them. It needs no AWS CLI.

``credentials_for`` picks between them as the AWS CLI itself would. A source is anything
with ``get()``, so another (one that reads the config files itself, say) can be added
without a client knowing. Keys are kept in memory only, left out of every repr, and never
logged.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

from libre_devops_helpers.aws.process import SIGN_IN_HINT, AwsCliError, AwsCliRunner, signed_out
from libre_devops_helpers.core.auth import utc_now
from libre_devops_helpers.core.errors import AuthError

ACCESS_KEY_ENV = "AWS_ACCESS_KEY_ID"
SECRET_KEY_ENV = "AWS_SECRET_ACCESS_KEY"
SESSION_TOKEN_ENV = "AWS_SESSION_TOKEN"
# Temporary credentials are fetched again this long before they expire, so that one in use
# does not run out between being read and the request it signs arriving.
REFRESH_MARGIN = timedelta(minutes=5)


@dataclass(frozen=True)
class Credentials:
    """One set of AWS credentials. All three parts are left out of repr, so that none can
    leak into a log; ``expires_on`` is None for keys that do not expire."""

    access_key_id: str = field(repr=False)
    secret_access_key: str = field(repr=False)
    session_token: str = field(default="", repr=False)
    expires_on: datetime | None = None

    def expires_within(self, window: timedelta, *, now: datetime | None = None) -> bool:
        """True when these expire within ``window`` of ``now``. Never, for keys that do not."""
        if self.expires_on is None:
            return False
        return self.expires_on - (now or utc_now()) <= window


class CredentialSource(Protocol):
    """Anything that can give AWS credentials to sign a request with."""

    def get(self) -> Credentials:
        """Credentials that are good now."""


class EnvironmentCredentials:
    """The access key the environment holds, as a pipeline sets one."""

    def __init__(self, environ: Mapping[str, str]) -> None:
        self._environ = environ

    @staticmethod
    def available(environ: Mapping[str, str]) -> bool:
        """True when the environment holds both halves of an access key."""
        return bool(environ.get(ACCESS_KEY_ENV, "").strip()) and bool(
            environ.get(SECRET_KEY_ENV, "").strip()
        )

    def get(self) -> Credentials:
        """The environment's access key, or an AuthError when it holds none."""
        if not self.available(self._environ):
            raise AuthError(
                f"no AWS access key in {ACCESS_KEY_ENV} and {SECRET_KEY_ENV}", hint=SIGN_IN_HINT
            )
        return Credentials(
            access_key_id=self._environ[ACCESS_KEY_ENV].strip(),
            secret_access_key=self._environ[SECRET_KEY_ENV].strip(),
            session_token=self._environ.get(SESSION_TOKEN_ENV, "").strip(),
        )


class CliCredentials:
    """The AWS CLI's own sign-in, for ``profile`` or (None) for the one it would pick.

    The AWS CLI renews what it can by itself (an Identity Center token, an assumed role).
    When its sign-in has run out it says so, and that is an AuthError saying how to sign in
    again: this never opens a browser itself.
    """

    def __init__(self, runner: AwsCliRunner | None = None, profile: str | None = None) -> None:
        self._runner = runner or AwsCliRunner()
        self._profile = profile

    def get(self) -> Credentials:
        """Credentials from ``aws configure export-credentials``."""
        args = ["configure", "export-credentials", "--format", "process"]
        if self._profile:
            args += ["--profile", self._profile]
        try:
            out = self._runner.run(*args)
        except AwsCliError as exc:
            if not signed_out(str(exc)):
                raise
            raise AuthError(
                f"the AWS CLI is not signed in{self._named()}", hint=SIGN_IN_HINT
            ) from None
        return _from_cli(out)

    def _named(self) -> str:
        return f" for profile {self._profile}" if self._profile else ""


def _from_cli(out: str) -> Credentials:
    """Credentials as ``aws configure export-credentials --format process`` prints them."""
    try:
        data: Any = json.loads(out)
    except json.JSONDecodeError:
        data = None
    if not isinstance(data, dict):
        raise AwsCliError("aws configure export-credentials did not return JSON")
    key, secret = data.get("AccessKeyId"), data.get("SecretAccessKey")
    if not isinstance(key, str) or not isinstance(secret, str) or not key or not secret:
        raise AwsCliError("aws configure export-credentials returned no access key")
    token = data.get("SessionToken")
    return Credentials(
        access_key_id=key,
        secret_access_key=secret,
        session_token=token if isinstance(token, str) else "",
        expires_on=_expiry(data.get("Expiration")),
    )


def _expiry(value: object) -> datetime | None:
    """When temporary credentials run out, or None for ones that say no time."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        when = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        raise AwsCliError("aws configure export-credentials returned no usable expiry") from None
    return when.astimezone(UTC) if when.tzinfo else when.replace(tzinfo=UTC)


class CachingCredentials:
    """Wraps a source and reuses its credentials until they are close to expiry.

    Asking the AWS CLI starts a process, so it is asked once and not for every request. The
    cache is in memory only. It is safe to share between threads.
    """

    def __init__(
        self,
        source: CredentialSource,
        *,
        margin: timedelta = REFRESH_MARGIN,
        now: Callable[[], datetime] = utc_now,
    ) -> None:
        self._source = source
        self._margin = margin
        self._now = now
        self._lock = threading.Lock()
        self._held: Credentials | None = None

    def get(self) -> Credentials:
        """The held credentials, or new ones when none are held or they are about to expire."""
        with self._lock:
            if self._held is None or self._held.expires_within(self._margin, now=self._now()):
                self._held = self._source.get()
            return self._held

    def refresh(self) -> None:
        """Drop the held credentials, so that the next request fetches new ones."""
        with self._lock:
            self._held = None


def credentials_for(
    profile: str | None, environ: Mapping[str, str], runner: AwsCliRunner | None = None
) -> CachingCredentials:
    """The credentials the AWS CLI would use: for a named ``profile`` its own, else the
    environment's access key when it holds one, else the AWS CLI's default sign-in."""
    if profile is None and EnvironmentCredentials.available(environ):
        return CachingCredentials(EnvironmentCredentials(environ))
    return CachingCredentials(CliCredentials(runner, profile))
