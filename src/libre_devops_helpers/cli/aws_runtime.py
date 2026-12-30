"""The CLI's AWS state: the profile, its credentials and clients, for one invocation."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Protocol, TypeVar

import requests

from libre_devops_helpers.aws import (
    AwsCliRunner,
    CachingCredentials,
    Profile,
    credentials_for,
    resolve,
)
from libre_devops_helpers.aws.sts import StsClient


class _Closeable(Protocol):
    def close(self) -> None:
        """Release the connection pool."""


_C = TypeVar("_C", bound=_Closeable)


class Host(Protocol):
    """What this needs from the CLI's Runtime (a Protocol, as runtime.py imports this)."""

    # Read-only properties, so a dataclass's plain fields satisfy them.
    @property
    def environ(self) -> Mapping[str, str]:
        """The environment variables the command sees."""

    @property
    def session(self) -> requests.Session | None:
        """The HTTP session to use, or None for each client's own (tests pass one)."""

    @property
    def aws_runner(self) -> AwsCliRunner:
        """Runs the AWS CLI (tests pass one over a fake subprocess)."""

    def verify(self) -> bool | str:
        """TLS verification for requests: True, or a CA bundle's path."""

    def track(self, client: _C) -> _C:
        """Close ``client`` when the command ends, and return it."""


class AwsRuntime:
    """The profile, credentials and clients for AWS, created as they are needed."""

    def __init__(self, runtime: Host) -> None:
        self.runtime = runtime
        self._credentials: dict[str | None, CachingCredentials] = {}

    def profile(self, name: str | None, region: str | None = None) -> Profile:
        """The AWS CLI profile called ``name`` (None: the AWS CLI's own choice), in
        ``region`` when one is given, else the region the environment or its config names."""
        return resolve(name, region, self.runtime.environ, self.runtime.aws_runner)

    def credentials(self, profile: Profile) -> CachingCredentials:
        """``profile``'s credentials, asked for once however many clients sign with them."""
        if profile.name not in self._credentials:
            self._credentials[profile.name] = credentials_for(
                profile.name, self.runtime.environ, self.runtime.aws_runner
            )
        return self._credentials[profile.name]

    def sts(self, profile: Profile) -> StsClient:
        """An STS client for ``profile``, closed when the command ends."""
        return self.runtime.track(
            StsClient.for_profile(
                profile,
                self.credentials(profile),
                session=self.runtime.session,
                verify=self.runtime.verify(),
            )
        )
