"""The config file: one TOML file, with a section per vendor.

Its path is, in order: an explicit path, the ``LDO_CONFIG`` environment variable, then the
platform config directory (``~/.config/ldo/config.toml`` on Linux and macOS, under
``%APPDATA%`` on Windows). It lives outside any repository because it describes
environments, not code, and it never holds a secret.

The top level holds what every vendor shares (the network: ``proxy``, ``no_proxy`` and
``ca_bundle``; see ``core.network``). Each vendor layer reads and
validates its own section (``[microsoft]``, ...) with the field readers here, so every
section rejects unknown keys and bad values the same way.
"""

from __future__ import annotations

import re
import tomllib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from libre_devops_helpers.core import brand, network
from libre_devops_helpers.core.config_path import default_config_path
from libre_devops_helpers.core.errors import ConfigError, ConfigNotFoundError
from libre_devops_helpers.core.keychain import NAMING, is_name
from libre_devops_helpers.core.secret_command import SecretCommand
from libre_devops_helpers.core.util import is_guid

CONFIG_HEADER = f"""\
# {brand.DISPLAY_NAME} ({brand.COMMAND}) configuration. Each vendor has its own section;
# every key is described in {brand.docs("configuration")}
#
# Behind a corporate proxy? Every HTTPS call, and the Azure CLI, go the same way. HTTPS_PROXY
# and NO_PROXY work as usual; these win over them (LDO_PROXY_ADDRESS wins over both).
# proxy = "127.0.0.1:3128"                  # e.g. cntlm or Px, for a proxy that wants NTLM
# no_proxy = "localhost,.corp.example"      # hosts that go direct
#
# Certificates: the public roots and this machine's store (where IT installs a TLS-inspecting
# proxy's root) are trusted. ca_bundle adds more; LDO_CA_BUNDLE or REQUESTS_CA_BUNDLE names a
# bundle to use exactly instead.
# ca_bundle = "~/certs/proxy-ca.pem"
"""

_NAME = re.compile(r"[a-z0-9][a-z0-9_-]*")
NETWORK_KEYS = ("ca_bundle", "proxy", "no_proxy")


@dataclass(frozen=True)
class ConfigFile:
    """The parsed file: shared settings, plus each vendor's raw section."""

    path: Path
    data: Mapping[str, Any] = field(default_factory=dict)
    ca_bundle: Path | None = None
    proxy: str | None = None
    no_proxy: tuple[str, ...] = ()

    def network_settings(self) -> network.NetworkSettings:
        """What the file says about the network, for ``core.network.configure``."""
        return network.NetworkSettings(self.proxy, self.no_proxy, self.ca_bundle)

    def section(self, name: str) -> Mapping[str, Any] | None:
        """A vendor's section, or None when the file has none."""
        value = self.data.get(name)
        if value is None:
            return None
        if not isinstance(value, dict):
            raise ConfigError(f"{self.path}: [{name}] must be a table")
        return value


def load_config_file(
    path: Path | None = None, *, sections: Iterable[str] | None = None
) -> ConfigFile:
    """Read and parse the config file. Raises ConfigNotFoundError when it is absent.

    ``sections`` names the vendor sections that may appear; anything else at the top
    level is then an error, so a typo fails loudly. None skips that check, for a library
    caller that only knows its own vendor.
    """
    path = path or default_config_path()
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise ConfigNotFoundError(
            f"config file not found: {path}",
            hint=f"create one with {brand.command('config init')}",
        ) from None
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from None
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path} is not valid TOML: {exc}") from None
    return parse_config_file(data, path, sections=sections)


def parse_config_file(
    data: Mapping[str, Any], path: Path, *, sections: Iterable[str] | None = None
) -> ConfigFile:
    """Validate already-parsed TOML's shared settings."""
    where = str(path)
    if sections is not None:
        reject_unknown(data, frozenset({*NETWORK_KEYS, *sections}), where)
    ca_bundle = data.get("ca_bundle")
    if ca_bundle is not None and not isinstance(ca_bundle, str):
        raise ConfigError(f"{where}: ca_bundle must be a path string")
    proxy = data.get("proxy")
    if proxy is not None and not isinstance(proxy, str):
        raise ConfigError(f'{where}: proxy must be a string, e.g. "127.0.0.1:3128"')
    return ConfigFile(
        path=path,
        data=dict(data),
        ca_bundle=Path(ca_bundle).expanduser() if ca_bundle else None,
        proxy=network.normalise_proxy(proxy, f"{where}: proxy") if proxy else None,
        no_proxy=network.split_list(data.get("no_proxy"), f"{where}: no_proxy"),
    )


# Field readers for vendor sections --------------------------------------------------


def check_name(name: str, where: str) -> None:
    """Profile and instance names are lowercase, so they are easy to type and complete."""
    if not _NAME.fullmatch(name):
        raise ConfigError(f"{where}: use lowercase letters, digits, '-' and '_' in names")


def keychain_name(data: Mapping[str, Any], key: str, where: str) -> str | None:
    """``data[key]`` as the name of a secret in the keychain, None when absent, or a
    ConfigError. It is only ever a name, so what cannot be one may be the secret itself, and
    is not repeated."""
    value = text(data, key, where)
    if value is not None and not is_name(value):
        raise ConfigError(
            f"{where}: {key} must be the name a secret is saved under: {NAMING}",
            hint=f"save the secret with {brand.command('secret set NAME')}, and put NAME here",
        )
    return value


def secret_command(
    data: Mapping[str, Any], key: str, where: str, path: Path
) -> SecretCommand | None:
    """``data[key]`` as the command that prints a secret, None when absent, or a ConfigError.
    ``path`` is the config file it is in. What cannot be a command may be the secret itself, and
    is not repeated."""
    value = data.get(key)
    if value is None:
        return None
    if not _is_command(value):
        raise ConfigError(
            f"{where}: {key} must be a list: a program, then each of its arguments",
            hint=f'such as {key} = ["op", "read", "op://Work/ServiceNow/password"]',
        )
    beside = key.replace("_command", "_keychain")
    if beside in data:
        raise ConfigError(f"{where}: set {beside} or {key}, not both")
    return SecretCommand(key, tuple(value), path)


def _is_command(value: object) -> bool:
    if not isinstance(value, list) or not value:
        return False
    return all(isinstance(word, str) and "\0" not in word for word in value) and bool(value[0])


def table(value: object, where: str) -> Mapping[str, Any]:
    """``value`` when it is a TOML table, else a ConfigError naming ``where``."""
    if not isinstance(value, dict):
        raise ConfigError(f"{where}: expected a table")
    return value


def guid(data: Mapping[str, Any], key: str, where: str) -> str | None:
    """``data[key]`` as a lowercase GUID, None when absent, or a ConfigError."""
    value = data.get(key)
    if value is None:
        return None
    if not isinstance(value, str) or not is_guid(value):
        raise ConfigError(f"{where}: {key} must be a GUID, got {value!r}")
    return value.strip().lower()


def text(data: Mapping[str, Any], key: str, where: str) -> str | None:
    """``data[key]`` as a stripped string, None when absent, or a ConfigError."""
    value = data.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        raise ConfigError(f"{where}: {key} must be a string")
    return value.strip()


def https_url(data: Mapping[str, Any], key: str, where: str) -> str | None:
    """``data[key]`` as an https URL without a trailing slash, None when absent, or a
    ConfigError. Tokens go with every request, so plain http is never acceptable."""
    value = text(data, key, where)
    if value is not None and not value.startswith("https://"):
        raise ConfigError(f"{where}: {key} must be an https:// URL")
    return value.rstrip("/") if value else None


def reject_unknown(data: Mapping[str, Any], allowed: frozenset[str], where: str) -> None:
    """A ConfigError naming any key in ``data`` outside ``allowed``: most often a typo."""
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise ConfigError(
            f"{where}: unknown key(s) {', '.join(unknown)} (allowed: {', '.join(sorted(allowed))})"
        )
