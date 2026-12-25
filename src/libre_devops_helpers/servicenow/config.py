"""The ``[servicenow]`` config section: named instances, and how to sign in to each.

Each profile is one instance and one account on it. Sign-in is OAuth by default, through
an OAuth application registry entry on the instance: in a browser (single sign-on and
MFA included, and headless too, by pasting back the address the browser lands on), or
with a password once. ``sign_in = "sdk"`` signs in in a browser too, through the
ServiceNow SDK application that instances come with, so it needs no entry of your own.
Either way the refresh token is kept, so later commands sign in by themselves. ``basic``
(the password with every request) is there for instances that allow it.

Passwords and client secrets never go in the file. They come from environment variables
(``SNOW_INSTANCE_PASSWORD`` and ``SNOW_CLIENT_SECRET`` unless a profile names others), from
the operating system's keychain under the names a profile gives, from the commands a profile
gives, or are asked for, hidden, when you sign in. Without a ``[servicenow]`` section,
``SNOW_INSTANCE_URL`` makes a profile called ``env``.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from libre_devops_helpers.core import brand
from libre_devops_helpers.core.config import (
    ConfigFile,
    check_name,
    keychain_name,
    load_config_file,
    reject_unknown,
    secret_command,
    table,
    text,
)
from libre_devops_helpers.core.errors import ConfigError
from libre_devops_helpers.core.secret_command import SecretCommand
from libre_devops_helpers.core.token_store import DEFAULT_TOKEN_CACHE, TOKEN_CACHES

SECTION = "servicenow"
ENV_PROFILE = "env"
URL_ENV = "SNOW_INSTANCE_URL"
USERNAME_ENV = "SNOW_INSTANCE_USERNAME"
PASSWORD_ENV = "SNOW_INSTANCE_PASSWORD"
CLIENT_ID_ENV = "SNOW_CLIENT_ID"
CLIENT_SECRET_ENV = "SNOW_CLIENT_SECRET"
PLACEHOLDER_HOST = "dev00000.service-now.com"
# Where the browser is sent after an OAuth sign-in: set it as the application registry
# entry's Redirect URL. Nothing needs to listen there; you paste the address back.
DEFAULT_REDIRECT_URI = "http://localhost:8765/callback"
# The ServiceNow SDK application, which instances come with for the platform's own
# developer tools: a public client (no secret), whose redirect is a page on the instance
# that shows the code to paste back. Reading that page needs the sdk_support_admin role.
SDK_CLIENT_ID = "543e5655f77746a28228c6009a599dfb"
SDK_REDIRECT_URI = "/sdk-oauth.do"
SDK_ROLE = "sdk_support_admin"

# oauth: a token and a kept refresh token, through an OAuth application registry entry.
# basic: the username and password with every request.
AUTH_METHODS = ("oauth", "basic")
# How an oauth profile signs in when it has no kept refresh token.
SIGN_INS = ("browser", "password", "sdk")
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_INSTANCE_NAME = re.compile(r"[a-z0-9][a-z0-9-]*")
_SECTION_KEYS = frozenset({"default_profile", "profiles"})
_PROFILE_KEYS = frozenset(
    {
        "description",
        "instance",
        "username",
        "auth",
        "client_id",
        "sign_in",
        "redirect_uri",
        "token_cache",
        "password_env",
        "client_secret_env",
        "password_keychain",
        "client_secret_keychain",
        "password_command",
        "client_secret_command",
        "public_client",
    }
)
# What sign_in = "sdk" settles itself, so a profile may not set them too.
_SDK_SETS = (
    "client_id",
    "redirect_uri",
    "client_secret_env",
    "client_secret_keychain",
    "client_secret_command",
    "public_client",
)

CONFIG_TEMPLATE = f"""\
# ServiceNow instances. Each profile is an instance and the account you sign in with.
# Passwords and client secrets come from the environment or your keychain, never this
# file. Without this section, {URL_ENV} and {USERNAME_ENV} make a profile called "{ENV_PROFILE}".
# Replace the placeholder instance, then run: {brand.COMMAND} snow whoami
[servicenow]
default_profile = "dev"

[servicenow.profiles.dev]
description = "Personal developer instance"
instance = "https://{PLACEHOLDER_HOST}"
# The OAuth application registry entry's client id (or {CLIENT_ID_ENV}). Its secret comes
# from {CLIENT_SECRET_ENV}, or is asked for when you sign in and then kept.
client_id = "<client id>"
# sign_in = "browser"   the default: a link to open in any browser, where you sign in as
#                       usual (single sign-on and MFA too); paste back where it lands
# sign_in = "sdk"       the same, but through the ServiceNow SDK application the
#                       instance comes with, not an entry of your own (no client_id):
#                       paste back the code the page shows. Needs the {SDK_ROLE} role
# sign_in = "password"  the username and password, once (from {PASSWORD_ENV}, or asked)
# public_client = true  the entry is a public client: no secret, PKCE alone
# username = "admin"    needed for sign_in = "password" and auth = "basic"
# redirect_uri = "{DEFAULT_REDIRECT_URI}"   must match the entry's Redirect URL
# token_cache = "file"  where the refresh token is kept: file (the default), keychain
#                       or memory
# auth = "basic"        instead of OAuth: the password with every request, where the
#                       instance allows it
# password_env = "{PASSWORD_ENV}"   another variable, for a second instance
# client_secret_env = "{CLIENT_SECRET_ENV}"
# password_keychain = "snow-dev"   the name of a password kept in the operating system's
#                       keychain ({brand.COMMAND} secret set snow-dev); the variable wins if set
# client_secret_keychain = "snow-dev-app"   the same, for the client secret
# password_command = ["op", "read", "op://Work/ServiceNow/password"]   or a command that
#                       prints it, such as a password manager's (client_secret_command too)
"""


@dataclass(frozen=True)
class Profile:
    """One ServiceNow instance, and the account to sign in to it with."""

    name: str
    instance: str
    username: str | None = None  # None: read from SNOW_INSTANCE_USERNAME when needed
    auth: str = "oauth"
    client_id: str | None = None  # None: read from SNOW_CLIENT_ID when signing in
    sign_in: str = "browser"
    redirect_uri: str = DEFAULT_REDIRECT_URI
    token_cache: str = DEFAULT_TOKEN_CACHE
    password_env: str = PASSWORD_ENV
    client_secret_env: str = CLIENT_SECRET_ENV
    # The names these are kept under in the operating system's keychain (core.keychain).
    password_keychain: str | None = None
    client_secret_keychain: str | None = None
    # The commands that print them, for a password manager (core.secret_command).
    password_command: SecretCommand | None = None
    client_secret_command: SecretCommand | None = None
    public_client: bool = False  # the entry has no secret; implied by sign_in = "sdk"
    description: str = ""

    @property
    def host(self) -> str:
        """The instance's host name, from its URL."""
        return urlsplit(self.instance).netloc

    @property
    def has_placeholder(self) -> bool:
        """Whether the instance is still the template's placeholder."""
        return self.host == PLACEHOLDER_HOST

    def require_real_instance(self) -> None:
        """A ConfigError when the instance is still the template's placeholder."""
        if self.has_placeholder:
            raise ConfigError(
                f"ServiceNow profile {self.name!r} still has the template's placeholder instance",
                hint="set its instance in the config file",
            )


@dataclass(frozen=True)
class ServiceNowConfig:
    """The parsed ``[servicenow]`` section."""

    path: Path | None
    profiles: Mapping[str, Profile]
    default_profile: str | None = None

    def get(self, name: str) -> Profile:
        """The profile called ``name``, or a ConfigError listing those there are."""
        try:
            return self.profiles[name]
        except KeyError:
            known = ", ".join(sorted(self.profiles)) or "none"
            raise ConfigError(
                f"unknown ServiceNow profile {name!r} (configured: {known})",
                hint=f"edit {self.path}" if self.path else None,
            ) from None


def instance_url(value: str, where: str) -> str:
    """``https://<name>.service-now.com``, or another https URL, without a trailing slash.

    A bare instance name (``dev12345``) means ``https://dev12345.service-now.com``.
    """
    value = value.strip()
    if _INSTANCE_NAME.fullmatch(value):
        return f"https://{value}.service-now.com"
    parts = urlsplit(value)
    # The password or token goes with every request, so plain http is never acceptable.
    if parts.scheme != "https" or not parts.netloc:
        raise ConfigError(f"{where}: instance must be an https:// URL or an instance name")
    if parts.path.strip("/") or parts.query or parts.fragment:
        raise ConfigError(f"{where}: instance must be the instance's address, with no path")
    if "@" in parts.netloc:
        raise ConfigError(f"{where}: instance must be the instance's address, with no sign-in")
    return f"https://{parts.netloc.lower()}"


def load_config(path: Path | None = None) -> ServiceNowConfig | None:
    """Read the config file's ``[servicenow]`` section, or None when it has none."""
    return from_file(load_config_file(path))


def from_file(file: ConfigFile) -> ServiceNowConfig | None:
    """Validate the ``[servicenow]`` section; None when the file has none."""
    section = file.section(SECTION)
    if section is None:
        return None
    where = f"{file.path}: [{SECTION}]"
    reject_unknown(section, _SECTION_KEYS, where)
    profiles = {
        name: _parse_profile(name, value, file.path)
        for name, value in table(section.get("profiles", {}), f"{where}.profiles").items()
    }
    default = text(section, "default_profile", where)
    if default is not None and default not in profiles:
        raise ConfigError(f"{where}: default_profile {default!r} is not a configured profile")
    return ServiceNowConfig(path=file.path, profiles=profiles, default_profile=default)


def profile_from_env(environ: Mapping[str, str] = os.environ) -> Profile | None:
    """The ``env`` profile from ``SNOW_INSTANCE_URL`` (and friends), or None without it."""
    url = environ.get(URL_ENV, "").strip()
    if not url:
        return None
    # OAuth once there is an application to sign in through; with a password to hand,
    # it signs in with that rather than a browser.
    return Profile(
        name=ENV_PROFILE,
        instance=instance_url(url, URL_ENV),
        username=environ.get(USERNAME_ENV, "").strip() or None,
        auth="oauth" if environ.get(CLIENT_ID_ENV, "").strip() else "basic",
        sign_in="password" if environ.get(PASSWORD_ENV) else "browser",
        description=f"from {URL_ENV}",
    )


def _parse_profile(name: str, value: object, path: Path) -> Profile:
    where = f"{path}: [{SECTION}.profiles.{name}]"
    check_name(name, where)
    data = table(value, where)
    reject_unknown(data, _PROFILE_KEYS, where)
    instance = text(data, "instance", where)
    if not instance:
        raise ConfigError(f"{where}: instance is required")
    auth = text(data, "auth", where) or "oauth"
    if auth not in AUTH_METHODS:
        raise ConfigError(f"{where}: auth must be one of {', '.join(AUTH_METHODS)}")
    sign_in = text(data, "sign_in", where)
    if sign_in is not None and sign_in not in SIGN_INS:
        raise ConfigError(f"{where}: sign_in must be one of {', '.join(SIGN_INS)}")
    redirect = text(data, "redirect_uri", where)
    if redirect is not None and not _redirect_ok(redirect):
        raise ConfigError(f"{where}: redirect_uri must be http://localhost... or an https:// URL")
    public = _flag(data, "public_client", where)
    if auth == "basic" and (sign_in or redirect or public is not None):
        raise ConfigError(
            f'{where}: sign_in, redirect_uri and public_client apply to auth = "oauth"'
        )
    _check_sign_in(data, sign_in, public, where)
    token_cache = text(data, "token_cache", where)
    if token_cache is not None and token_cache not in TOKEN_CACHES:
        raise ConfigError(f"{where}: token_cache must be one of {', '.join(TOKEN_CACHES)}")
    if token_cache is not None and auth != "oauth":
        raise ConfigError(
            f'{where}: token_cache applies to auth = "oauth"',
            hint="basic sign-in sends the password each time, so there is nothing to keep",
        )
    return Profile(
        name=name,
        instance=instance_url(instance, where),
        username=text(data, "username", where) or None,
        auth=auth,
        client_id=text(data, "client_id", where) or None,
        sign_in=sign_in or "browser",
        redirect_uri=redirect or DEFAULT_REDIRECT_URI,
        token_cache=token_cache or DEFAULT_TOKEN_CACHE,
        password_env=_env_name(data, "password_env", where) or PASSWORD_ENV,
        client_secret_env=_env_name(data, "client_secret_env", where) or CLIENT_SECRET_ENV,
        password_keychain=keychain_name(data, "password_keychain", where),
        client_secret_keychain=keychain_name(data, "client_secret_keychain", where),
        password_command=secret_command(data, "password_command", where, path),
        client_secret_command=secret_command(data, "client_secret_command", where, path),
        public_client=bool(public),
        description=text(data, "description", where) or "",
    )


def _check_sign_in(
    data: Mapping[str, Any], sign_in: str | None, public: bool | None, where: str
) -> None:
    """What each sign_in allows beside it."""
    if sign_in == "sdk":
        given = [key for key in _SDK_SETS if key in data]
        if given:
            raise ConfigError(
                f'{where}: sign_in = "sdk" signs in through the instance\'s own ServiceNow SDK '
                f"application, so it takes no {', '.join(given)}",
                hint='for an application registry entry of your own, use sign_in = "browser"',
            )
    if sign_in == "password" and public:
        raise ConfigError(
            f'{where}: sign_in = "password" needs a client secret, which a public client '
            "does not have",
            hint='a public client signs in with sign_in = "browser"',
        )


def _flag(data: Mapping[str, Any], key: str, where: str) -> bool | None:
    value = data.get(key)
    if value is None:
        return None
    if not isinstance(value, bool):
        raise ConfigError(f"{where}: {key} must be true or false")
    return value


def _redirect_ok(uri: str) -> bool:
    parts = urlsplit(uri)
    if parts.scheme == "https" and parts.netloc:
        return True
    return parts.scheme == "http" and parts.hostname in {"localhost", "127.0.0.1"}


def _env_name(data: Mapping[str, Any], key: str, where: str) -> str | None:
    value = text(data, key, where)
    if value is not None and not _ENV_NAME.fullmatch(value):
        raise ConfigError(f"{where}: {key} must be an environment variable name")
    return value
