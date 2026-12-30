"""Per-invocation state for the CLI.

``Runtime`` holds what every vendor shares: the config file, TLS settings, the HTTP
session, the environment, the clock, and the clients to close at exit. Each vendor has
its own runtime hanging off it (``runtime.microsoft``), holding that vendor's profiles,
credentials and clients. Everything is created lazily, so ``--help`` never touches a
CLI tool or the network.
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
import webbrowser
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Protocol, TypedDict, TypeVar

import requests
import typer

from libre_devops_helpers.atlassian.config import SECTION as ATLASSIAN
from libre_devops_helpers.aws import AwsCliRunner
from libre_devops_helpers.cli import render
from libre_devops_helpers.cli.atlassian_runtime import AtlassianRuntime
from libre_devops_helpers.cli.aws_runtime import AwsRuntime
from libre_devops_helpers.cli.gcp_runtime import GcpRuntime
from libre_devops_helpers.cli.servicenow_runtime import ServiceNowRuntime
from libre_devops_helpers.core import brand, network
from libre_devops_helpers.core.auth import CachingTokenProvider, utc_now
from libre_devops_helpers.core.browser import can_launch_browser
from libre_devops_helpers.core.config import ConfigFile, load_config_file
from libre_devops_helpers.core.errors import ConfigError, ConfigNotFoundError
from libre_devops_helpers.core.keychain import Keychain, open_keychain
from libre_devops_helpers.core.process import Runner, find_program
from libre_devops_helpers.core.token_store import TokenStore
from libre_devops_helpers.gcp import GcloudRunner
from libre_devops_helpers.microsoft.auth import credential_for
from libre_devops_helpers.microsoft.automation import AutomationClient
from libre_devops_helpers.microsoft.azcli import AzCli
from libre_devops_helpers.microsoft.azure import AzureClient
from libre_devops_helpers.microsoft.config import DELEGATED_AUTH, MicrosoftConfig, Profile
from libre_devops_helpers.microsoft.config import SECTION as MICROSOFT
from libre_devops_helpers.microsoft.config import from_file as microsoft_from_file
from libre_devops_helpers.microsoft.copilot.catalog import CatalogClient
from libre_devops_helpers.microsoft.detections import DetectionsClient
from libre_devops_helpers.microsoft.entra import EntraClient
from libre_devops_helpers.microsoft.graph import GraphClient
from libre_devops_helpers.microsoft.incidents import IncidentsClient
from libre_devops_helpers.microsoft.intune import IntuneClient
from libre_devops_helpers.microsoft.keyvault import KeyVaultClient
from libre_devops_helpers.microsoft.loganalytics import LogAnalyticsClient
from libre_devops_helpers.microsoft.logicapps import LogicAppsClient
from libre_devops_helpers.microsoft.news import NewsClient
from libre_devops_helpers.microsoft.pim import AzurePimClient, GraphPimClient
from libre_devops_helpers.microsoft.planner import PlannerClient
from libre_devops_helpers.microsoft.policy import PolicyClient
from libre_devops_helpers.microsoft.process import AzCliError, AzureCliRunner
from libre_devops_helpers.microsoft.xdr import XdrClient
from libre_devops_helpers.servicenow.config import SECTION as SERVICENOW

# Every vendor section the config file may hold. Anything else at the top level is a typo.
SECTIONS = (MICROSOFT, SERVICENOW, ATLASSIAN)


def _prompt(message: str) -> None:
    render.notify(message)


def _on_a_terminal() -> bool:
    return sys.stdin.isatty() and sys.stderr.isatty()


def _confirm(question: str) -> bool:
    return typer.confirm(typer.style(question, fg="cyan"), default=True, err=True)


def _ask(question: str, secret: bool) -> str:
    return str(typer.prompt(typer.style(question, fg="cyan"), hide_input=secret, err=True))


# LDO_REAUTH: unset (or "prompt") asks on a terminal, "device-code" asks and then signs
# in with a device code, and "off" never asks, so a lapsed sign-in is an error at once.
_REAUTH_OFF = {"off", "never", "no", "false", "0"}


class _Closeable(Protocol):
    def close(self) -> None:
        """Release the connection pool."""


C = TypeVar("C", bound=_Closeable)
C_co = TypeVar("C_co", bound=_Closeable, covariant=True)


class _ProfileClient(Protocol[C_co]):
    """A client class, built for a profile: every service client's ``for_profile``."""

    def for_profile(
        self,
        profile: Profile,
        tokens: CachingTokenProvider,
        *,
        verify: bool | str,
        session: requests.Session | None,
    ) -> C_co:
        """A client for ``profile``, with its tokens from ``tokens``."""


class _ClientOptions(TypedDict):
    """What every client is built with: how to verify TLS, and the session (tests' own)."""

    verify: bool | str
    session: requests.Session | None


@dataclass
class Runtime:
    """What every command shares.

    Tests pass an ``az_runner``, an ``aws_runner`` and a ``gcloud_runner`` wrapping a fake
    subprocess, a ``session`` routing HTTP through a fake adapter, an ``environ`` for
    credentials that read the environment, a ``clock`` and ``sleep`` so a watch runs
    without waiting, and a ``now`` for the time of day.
    """

    config_path: Path | None = None
    az_runner: AzureCliRunner = field(default_factory=AzureCliRunner)
    aws_runner: AwsCliRunner = field(default_factory=AwsCliRunner)
    gcloud_runner: GcloudRunner = field(default_factory=GcloudRunner)
    session: requests.Session | None = None
    environ: Mapping[str, str] = field(default_factory=lambda: os.environ)
    clock: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] = time.sleep
    # The time of day, for a command that sends one or measures from one.
    now: Callable[[], datetime] = utc_now
    # Where a credential shows a sign-in prompt (a URL, or a device code): stderr.
    notify: Callable[[str], None] = _prompt
    # Whether someone is there to answer a question, and how to ask it.
    interactive: Callable[[], bool] = _on_a_terminal
    confirm: Callable[[str], bool] = _confirm
    # Asks a question and returns the answer; the flag hides what is typed (a secret).
    ask: Callable[[str, bool], str] = _ask
    # Whether a browser can be opened here, and how to open one on a sign-in link.
    has_browser: Callable[[], bool] = can_launch_browser
    open_browser: Callable[[str], object] = webbrowser.open
    # Tests replace the store a profile's token_cache would open.
    token_store: TokenStore | None = None
    # Opens the operating system's store of secrets (tests pass one of their own).
    keychain: Callable[[], Keychain] = open_keychain
    # How the local tools a command runs (terraform, terraform-docs) are found and run.
    find_command: Callable[[str], str | None] = find_program
    command_runner: Runner = subprocess.run
    _file: ConfigFile | None = field(default=None, init=False)
    _microsoft: MicrosoftRuntime | None = field(default=None, init=False)
    _servicenow: ServiceNowRuntime | None = field(default=None, init=False)
    _atlassian: AtlassianRuntime | None = field(default=None, init=False)
    _aws: AwsRuntime | None = field(default=None, init=False)
    _gcp: GcpRuntime | None = field(default=None, init=False)
    _closers: list[Callable[[], None]] = field(default_factory=list, init=False)

    @property
    def microsoft(self) -> MicrosoftRuntime:
        """The Microsoft side of this run, made the first time it is asked for."""
        if self._microsoft is None:
            self._microsoft = MicrosoftRuntime(self)
        return self._microsoft

    @property
    def servicenow(self) -> ServiceNowRuntime:
        """The ServiceNow side of this run, made the first time it is asked for."""
        if self._servicenow is None:
            self._servicenow = ServiceNowRuntime(self)
        return self._servicenow

    @property
    def atlassian(self) -> AtlassianRuntime:
        """The Jira and Confluence side of this run, made the first time it is asked for."""
        if self._atlassian is None:
            self._atlassian = AtlassianRuntime(self)
        return self._atlassian

    @property
    def aws(self) -> AwsRuntime:
        """The AWS side of this run, made the first time it is asked for."""
        if self._aws is None:
            self._aws = AwsRuntime(self)
        return self._aws

    @property
    def gcp(self) -> GcpRuntime:
        """The Google Cloud side of this run, made the first time it is asked for."""
        if self._gcp is None:
            self._gcp = GcpRuntime(self)
        return self._gcp

    def config_file(self) -> ConfigFile:
        """The config file, loaded once. Raises ConfigNotFoundError when it is absent."""
        if self._file is None:
            self._file = load_config_file(self.config_path, sections=SECTIONS)
        return self._file

    def optional_config_file(self) -> ConfigFile | None:
        """The config file, or None when it does not exist (other errors still raise)."""
        try:
            return self.config_file()
        except ConfigNotFoundError:
            return None

    def verify(self) -> bool | str:
        """TLS verification for the clients: True, meaning core.network's bundle (the
        public roots, the OS store and the config's ca_bundle, or an explicit bundle)."""
        return True

    def configure_network(self) -> None:
        """Apply the config file's proxy and certificate settings to every call from now on.

        A config file with a mistake in it is reported by the command that reads it; until
        then the network keeps its defaults, so a command that needs no config still runs.
        """
        try:
            file = self.optional_config_file()
        except ConfigError:
            return
        network.configure(file.network_settings() if file else network.NetworkSettings())

    def track(self, client: C) -> C:
        """Close ``client`` when the command finishes."""
        self._closers.append(client.close)
        return client

    def close(self) -> None:
        """Close every client this run made, the last made first."""
        while self._closers:
            self._closers.pop()()


class MicrosoftRuntime:
    """Microsoft profiles, credentials and clients for one invocation."""

    def __init__(self, runtime: Runtime) -> None:
        self.runtime = runtime
        self._config: MicrosoftConfig | None = None
        self._tokens: dict[str, CachingTokenProvider] = {}

    @property
    def az(self) -> AzCli:
        """The Azure CLI's accounts, for profile switching and the active account."""
        return AzCli(self.runtime.az_runner)

    def config(self) -> MicrosoftConfig:
        """The ``[microsoft]`` section, parsed once."""
        if self._config is None:
            self._config = microsoft_from_file(self.runtime.config_file())
        return self._config

    def optional_config(self) -> MicrosoftConfig | None:
        """The ``[microsoft]`` section, or None when there is no config file or section."""
        file = self.runtime.optional_config_file()
        if file is None or file.section(MICROSOFT) is None:
            return None
        return self.config()

    def profile(self, name: str | None) -> Profile:
        """The profile to act on.

        ``name`` (from --profile or LDO_PROFILE) wins, then the section's
        default_profile, then the Azure CLI's active account as an unnamed profile.
        """
        if name:
            profile = self.config().get(name)
        else:
            config = self.optional_config()
            if config is not None and config.default_profile:
                profile = config.get(config.default_profile)
            else:
                return self._active_account_profile()
        profile.require_real_ids()
        return profile

    def tokens(self, profile: Profile) -> CachingTokenProvider:
        """The profile's credential, wrapped in a cache shared by every client."""
        if profile.name not in self._tokens:
            credential = credential_for(
                profile,
                runner=self.runtime.az_runner,
                session=self.runtime.session,
                verify=self.runtime.verify(),
                environ=self.runtime.environ,
                notify=self.runtime.notify,
                reauthenticate=self._reauthenticate,
                token_store=self.runtime.token_store,
                keychain=self.runtime.keychain,
            )
            self._tokens[profile.name] = CachingTokenProvider(credential)
        return self._tokens[profile.name]

    def sign_out(self, profile: Profile) -> bool:
        """Forget the sign-in ``profile`` keeps between commands. True when it had one."""
        if profile.auth not in DELEGATED_AUTH:
            return False  # it keeps none, and its secret need not be read to know that
        credential = credential_for(
            profile,
            runner=self.runtime.az_runner,
            session=self.runtime.session,
            verify=self.runtime.verify(),
            environ=self.runtime.environ,
            notify=self.runtime.notify,
            token_store=self.runtime.token_store,
            keychain=self.runtime.keychain,
        )
        forget = getattr(credential, "sign_out", None)
        return bool(forget(profile.tenant_id)) if callable(forget) else False

    def _reauthenticate(self, tenant_id: str, reason: str) -> bool:
        """Offer to sign the Azure CLI in to ``tenant_id`` again, then carry on.

        Only on a terminal, and only from the main thread (a worker must not block on a
        question). The CLI's active account is put back afterwards, since ``az login``
        changes it and other shells rely on it.
        """
        mode = self.runtime.environ.get(brand.env_var("REAUTH"), "").strip().lower()
        if mode in _REAUTH_OFF or not self.runtime.interactive():
            return False
        if threading.current_thread() is not threading.main_thread():
            return False
        if not self.runtime.confirm(
            f"The Azure CLI's sign-in to tenant {tenant_id} has lapsed: {reason}. "
            "Sign in again now?"
        ):
            return False
        try:
            previous = self.az.current_account()
        except AzCliError:
            previous = None
        self.az.login(tenant_id, device_code=mode == "device-code", allow_no_subscriptions=True)
        if previous is not None:
            try:
                self.az.set_account(previous.id)
            except AzCliError as exc:
                render.warn(f"signed in, but could not restore the active account: {exc}")
        return True

    def _client(self, kind: _ProfileClient[C], profile: Profile) -> C:
        """A ``kind`` of client for ``profile``, closed when the command ends: every client
        verifies TLS the same way and takes its tokens from the profile's credential."""
        client = kind.for_profile(profile, self.tokens(profile), **self._options())
        return self.runtime.track(client)

    def _options(self) -> _ClientOptions:
        return {"verify": self.runtime.verify(), "session": self.runtime.session}

    def entra(self, profile: Profile) -> EntraClient:
        """An Entra ID client for ``profile`` (through Graph), closed when the command ends."""
        return self._client(EntraClient, profile)

    def graph(self, profile: Profile) -> GraphClient:
        """A Graph client for ``profile``, closed when the command ends."""
        return self._client(GraphClient, profile)

    def automation(self, profile: Profile) -> AutomationClient:
        """An Azure Automation client for ``profile``, closed when the command ends."""
        return self._client(AutomationClient, profile)

    def logicapps(self, profile: Profile) -> LogicAppsClient:
        """A Logic Apps client for ``profile``, closed when the command ends."""
        return self._client(LogicAppsClient, profile)

    def incidents(self, profile: Profile) -> IncidentsClient:
        """A Defender XDR incidents client for ``profile``, closed when the command ends."""
        return self._client(IncidentsClient, profile)

    def copilot_catalog(self, profile: Profile) -> CatalogClient:
        """An app catalog client for ``profile`` (through Graph), for Copilot agents' app
        packages, closed when the command ends."""
        return self._client(CatalogClient, profile)

    def detections(self, profile: Profile) -> DetectionsClient:
        """A Defender XDR custom detection rules client for ``profile``, closed when the
        command ends."""
        return self._client(DetectionsClient, profile)

    def xdr(self, profile: Profile) -> XdrClient:
        """A Defender for Endpoint client for ``profile``, closed when the command ends."""
        return self._client(XdrClient, profile)

    def intune(self, profile: Profile) -> IntuneClient:
        """An Intune client for ``profile``, closed when the command ends."""
        return self._client(IntuneClient, profile)

    def news(self, profile: Profile) -> NewsClient:
        """A Message Center client for ``profile``, closed when the command ends."""
        return self._client(NewsClient, profile)

    def planner(self, profile: Profile) -> PlannerClient:
        """A Planner client for ``profile``, closed when the command ends."""
        return self._client(PlannerClient, profile)

    def azure(self, profile: Profile) -> AzureClient:
        """An Azure Resource Manager client for ``profile``, closed when the command ends."""
        return self._client(AzureClient, profile)

    def policy(self, profile: Profile) -> PolicyClient:
        """An Azure Policy client for ``profile``, closed when the command ends."""
        return self._client(PolicyClient, profile)

    def keyvault(self, profile: Profile, vault: str) -> KeyVaultClient:
        """A client for the Key Vault ``vault``, in ``profile``'s cloud, closed when the command
        ends."""
        return self.runtime.track(
            KeyVaultClient.for_profile(profile, self.tokens(profile), vault, **self._options())
        )

    def logs(self, profile: Profile) -> LogAnalyticsClient:
        """A Log Analytics client for ``profile``, closed when the command ends."""
        return self._client(LogAnalyticsClient, profile)

    def azure_pim(self, profile: Profile) -> AzurePimClient:
        """A PIM client for Azure resources in ``profile``, closed when the command ends."""
        return self._client(AzurePimClient, profile)

    def graph_pim(self, profile: Profile) -> GraphPimClient:
        """A PIM client for Entra roles and groups in ``profile``, closed when the command ends."""
        return self._client(GraphPimClient, profile)

    def subscription_ids(self, profile: Profile, chosen: list[str] | None = None) -> list[str]:
        """The subscriptions an Azure command covers: ``chosen``, the profile's pinned one,
        or every subscription the credential can see in the profile's tenant."""
        if chosen:
            return chosen
        if profile.subscription_id:
            return [profile.subscription_id]
        return [item.id for item in self.azure(profile).subscriptions(profile.tenant_id)]

    def _active_account_profile(self) -> Profile:
        account = self.az.current_account()
        if account is None:
            raise AzCliError(
                "no profile selected and the Azure CLI is not signed in",
                hint="pass --profile, set default_profile, or run "
                f"{brand.command('az use <profile>')}",
            )
        return Profile(
            name="az-active",
            tenant_id=account.tenant_id,
            subscription_id=None if account.tenant_level else account.id,
            description="the Azure CLI's active account",
        )
