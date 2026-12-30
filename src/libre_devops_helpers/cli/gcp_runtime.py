"""The CLI's Google Cloud state: the profile, its token and clients, for one invocation."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Protocol, TypeVar

import requests

from libre_devops_helpers.gcp import (
    CachingToken,
    GcloudRunner,
    GcpServiceClient,
    Profile,
    resolve,
    token_for,
)
from libre_devops_helpers.gcp.identity import IdentityClient
from libre_devops_helpers.gcp.resourcemanager import ResourceManagerClient


class _Closeable(Protocol):
    def close(self) -> None:
        """Release the connection pool."""


_C = TypeVar("_C", bound=_Closeable)
_G = TypeVar("_G", bound=GcpServiceClient)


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
    def gcloud_runner(self) -> GcloudRunner:
        """Runs gcloud (tests pass one over a fake subprocess)."""

    def verify(self) -> bool | str:
        """TLS verification for requests: True, or a CA bundle's path."""

    def track(self, client: _C) -> _C:
        """Close ``client`` when the command ends, and return it."""


class GcpRuntime:
    """The profile, token and clients for Google Cloud, created as they are needed."""

    def __init__(self, runtime: Host) -> None:
        self.runtime = runtime
        self._tokens: dict[str | None, CachingToken] = {}

    def profile(self, name: str | None, project: str | None = None) -> Profile:
        """The gcloud configuration called ``name`` (None: the one gcloud has active), with
        ``project`` when one is given, else the one the environment or it names."""
        return resolve(name, project, self.runtime.environ, self.runtime.gcloud_runner)

    def token(self, profile: Profile) -> CachingToken:
        """``profile``'s token, asked for once however many clients send it."""
        if profile.name not in self._tokens:
            self._tokens[profile.name] = token_for(
                profile.name, self.runtime.environ, self.runtime.gcloud_runner
            )
        return self._tokens[profile.name]

    def identity(self, profile: Profile) -> IdentityClient:
        """A client that says who ``profile`` is signed in as, closed when the command ends."""
        return self._client(IdentityClient, profile)

    def resource_manager(self, profile: Profile) -> ResourceManagerClient:
        """A Cloud Resource Manager client for ``profile``, closed likewise."""
        return self._client(ResourceManagerClient, profile)

    def _client(self, kind: type[_G], profile: Profile) -> _G:
        return self.runtime.track(
            kind.create(
                self.token(profile),
                session=self.runtime.session,
                verify=self.runtime.verify(),
            )
        )
