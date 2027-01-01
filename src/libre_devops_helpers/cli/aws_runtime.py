"""The CLI's AWS state: the profile, its credentials and clients, for one invocation."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Protocol, TypeVar

import requests

from libre_devops_helpers.aws import (
    AwsCliRunner,
    AwsServiceClient,
    CachingCredentials,
    Profile,
    credentials_for,
    resolve,
)
from libre_devops_helpers.aws.account import AccountClient
from libre_devops_helpers.aws.iam import IamClient
from libre_devops_helpers.aws.sts import StsClient
from libre_devops_helpers.aws.tagging import TaggingClient


class _Closeable(Protocol):
    def close(self) -> None:
        """Release the connection pool."""


_C = TypeVar("_C", bound=_Closeable)
_A = TypeVar("_A", bound=AwsServiceClient)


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
        return self._client(StsClient, profile)

    def account(self, profile: Profile) -> AccountClient:
        """A client for the account API of ``profile``'s partition, closed likewise."""
        return self._client(AccountClient, profile)

    def tagging(self, profile: Profile, region: str | None = None) -> TaggingClient:
        """A tagging client for ``profile`` in ``region`` (None: the profile's own), closed
        likewise."""
        return self._client(TaggingClient, profile, region)

    def iam(self, profile: Profile) -> IamClient:
        """An IAM client for the partition ``profile``'s region is in, closed likewise."""
        return self._client(IamClient, profile)

    def usable_regions(self, profile: Profile) -> list[str]:
        """The names of the regions ``profile``'s account may use now."""
        return [region.name for region in self.account(profile).regions() if region.enabled]

    def _client(self, kind: type[_A], profile: Profile, region: str | None = None) -> _A:
        return self.runtime.track(
            kind.create(
                self.credentials(profile),
                region or profile.region,
                session=self.runtime.session,
                verify=self.runtime.verify(),
            )
        )
