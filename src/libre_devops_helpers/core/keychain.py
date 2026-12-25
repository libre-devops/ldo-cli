"""Secrets kept in the operating system's own store, for profiles to name.

A password or an API token is saved once, under a name, and a profile in the config file
says only the name (``password_keychain = "snow-dev"``). An environment variable still
wins, so a pipeline needs no store. It is kept in:

- Windows: Credential Manager, as a generic credential called ``ldo:<name>``;
- macOS: the login keychain, through ``security``, which macOS comes with;
- Linux: the Secret Service (GNOME Keyring, KWallet, KeePassXC), through ``secret-tool``.

Each is found by the same service and name, and written the same way, by every tool that
reads this config file, so a secret saved by one is there for the others. Only your own
account can read it, but any program running as you can.

A secret comes back exactly as it was given or not at all. Saving one reads it back, and is
an error when it differs; one that a store would cut short is refused before it is sent. It
never goes on a command line, where other accounts could see it, and no error repeats it.

A sign-in's refresh token is another matter: see ``token_store``.
"""

from __future__ import annotations

import contextlib
import logging
import re
import subprocess
import sys
from abc import ABC, abstractmethod
from collections.abc import Callable, Mapping
from typing import ClassVar, Protocol

from libre_devops_helpers.core import brand
from libre_devops_helpers.core.errors import AuthError, CommandError, InputError
from libre_devops_helpers.core.process import CommandRunner, Exchange, Runner
from libre_devops_helpers.core.secret_command import SecretCommand
from libre_devops_helpers.core.token_store import TokenStore

log = logging.getLogger(__name__)

# The service every secret is kept under: the config directory's name, which the tools
# that share the config file share.
SERVICE = brand.CONFIG_DIR
# Safe wherever it goes: a credential's name, a command's argument, a line `security` reads.
_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
NAMING = "lowercase letters, digits, '-' and '_', and at most 64 of them"


def is_name(value: str) -> bool:
    """Whether a secret can be saved under ``value``."""
    return _NAME.fullmatch(value) is not None


def checked_name(value: str) -> str:
    """``value`` when a secret can be saved under it, else an InputError."""
    if not is_name(value):
        raise InputError(f"a secret's name is {NAMING}")
    return value


class Keychain(ABC):
    """An operating system's store of secrets, each under a name."""

    title: ClassVar[str]  # what a sentence calls it
    hint: ClassVar[str]  # what to do where it cannot be reached
    limit: ClassVar[int]  # the most bytes one secret can be
    encoding: ClassVar[str] = "utf-8"
    tries: ClassVar[int] = 1  # how often a change is made, until it is there to see

    def load(self, key: str) -> str | None:
        """The secret saved as ``key``, or None."""
        kept = self._read(checked_name(key))
        if not kept:
            return None
        try:
            return kept.decode(self.encoding)
        except UnicodeDecodeError:
            raise AuthError(f"what {self.title} keeps as {key!r} is not text") from None

    def save(self, key: str, value: str) -> None:
        """Save ``value`` as ``key``, replacing what was there, and check that it is there."""
        name, data = checked_name(key), self._bytes(value)
        with self._turn():
            for _ in range(self.tries):
                self._write(name, data)
                if self._read_back(name) == data:
                    return
        raise AuthError(
            f"{self.title} did not keep the secret as it was given",
            hint="another entry may have the same name: "
            f"{brand.command(f'secret delete {key}')}, then save it again",
        )

    def delete(self, key: str) -> bool:
        """Remove ``key``. True when there was something to remove, and now there is not."""
        name, removed = checked_name(key), False
        with self._turn():
            for _ in range(self.tries):
                if not self._remove(name):
                    return removed
                removed = True
                if self._read_back(name) is None:
                    return True
        raise AuthError(
            f"{self.title} still has a secret called {key!r}",
            hint="there may be more than one: run the same again to remove the next",
        )

    def _bytes(self, value: str) -> bytes:
        """``value`` as this store keeps it: an InputError for one it would not give back."""
        if not value:
            raise InputError("the secret is empty")
        if "\0" in value:
            raise InputError("the secret has a null character in it, which would end it there")
        try:
            data = value.encode(self.encoding)
        except UnicodeEncodeError:
            raise InputError("the secret is not text") from None
        if len(data) > self.limit:
            raise InputError(
                f"the secret is too long for {self.title}",
                hint=f"it can be {self.limit} bytes, and this is {len(data)}",
            )
        return data

    def _turn(self) -> contextlib.AbstractContextManager[None]:
        """Held while an entry is changed and checked: nothing, for a store that takes changes
        from several commands at once."""
        return contextlib.nullcontext()

    def _read_back(self, name: str) -> bytes | None:
        """The bytes kept as ``name``, or None, once a change to it can be seen."""
        return self._read(name)

    @abstractmethod
    def _read(self, name: str) -> bytes | None:
        """The bytes kept as ``name``, or None."""

    @abstractmethod
    def _write(self, name: str, data: bytes) -> None:
        """Keep ``data`` as ``name``, replacing what was there."""

    @abstractmethod
    def _remove(self, name: str) -> bool:
        """Remove one entry called ``name``. True when there was one."""


class CredentialApi(Protocol):
    """Credential Manager's calls (``core.credential_manager``, which only Windows has)."""

    def read(self, target: str) -> bytes | None:
        """The bytes kept under ``target``, or None."""

    def write(self, target: str, user: str, blob: bytes) -> None:
        """Keep ``blob`` under ``target``, replacing what was there."""

    def delete(self, target: str) -> bool:
        """Remove ``target``. True when there was one."""

    def turn(self, name: str) -> contextlib.AbstractContextManager[None]:
        """Wait for whoever holds the lock called ``name``, and hold it meanwhile."""

    def settle(self) -> None:
        """Wait until a read shows what is kept, and not what a program was just told."""


class WindowsCredentials(Keychain):
    """Windows Credential Manager's generic credentials, called ``<service>:<name>``.

    The secret is UTF-16, as Windows' own tools write it, so one added by hand in
    Credential Manager, or with ``cmdkey``, is read as well.

    Windows mixes up credentials that several programs change at the same moment, whichever
    credentials they are: one that was saved can be gone, and one that was removed back, and a
    program that looks at once is told that all is well. Of those that six programs saved at
    once, 3 in 100 were lost, and of those they removed, 14 in 100 (Windows 11 build 26300, and
    Windows Server 2022 and 2025 do it too). So the tools that share these entries take turns to
    change them, and as no other program does, each change is looked at once Windows has settled,
    and made again when it is not there.
    """

    title = "Windows Credential Manager"
    hint = (
        "it needs a normal sign-in to Windows, which a service or an SSH session may not "
        "have: there, use the environment variable"
    )
    limit = 2560  # CRED_MAX_CREDENTIAL_BLOB_SIZE
    encoding = "utf-16-le"
    tries = 5

    def __init__(self, api: CredentialApi, service: str = SERVICE) -> None:
        self._api = api
        self._service = service

    def _read(self, name: str) -> bytes | None:
        try:
            return self._api.read(self._target(name))
        except OSError as exc:
            raise self._refused("read", exc) from None

    def _write(self, name: str, data: bytes) -> None:
        try:
            self._api.write(self._target(name), name, data)
        except OSError as exc:
            raise self._refused("write to", exc) from None

    def _remove(self, name: str) -> bool:
        try:
            return self._api.delete(self._target(name))
        except OSError as exc:
            raise self._refused("write to", exc) from None

    def _turn(self) -> contextlib.AbstractContextManager[None]:
        return self._api.turn(f"Local\\{self._service}-keychain")

    def _read_back(self, name: str) -> bytes | None:
        self._api.settle()
        return self._read(name)

    def _target(self, name: str) -> str:
        return f"{self._service}:{name}"

    def _refused(self, action: str, exc: OSError) -> AuthError:
        return AuthError(f"cannot {action} {self.title}: {exc.strerror or exc}", hint=self.hint)


class _CommandKeychain(Keychain):
    """One reached through a command, which is given a secret on standard input only."""

    def __init__(self, command: CommandRunner, service: str) -> None:
        self._command = command
        self._service = service

    def _ask(self, action: str, *args: str, stdin: bytes = b"") -> Exchange:
        """Run the command: not being able to is a failure of the keychain."""
        try:
            return self._command.exchange(*args, stdin=stdin)
        except CommandError as exc:
            hint = exc.hint or self.hint
            raise AuthError(f"cannot {action} {self.title}: {exc}", hint=hint) from None

    def _refused(self, action: str, why: str) -> AuthError:
        return AuthError(f"cannot {action} {self.title}: {why}", hint=self.hint)


# What `security` ends with: the last byte of the keychain's own error. The first is no such
# entry. It gives the others without a word when it reads.
_MAC_NOT_FOUND = 44
_MAC_REFUSALS = {
    36: "it is locked, and nobody can be asked to unlock it here",
    51: "it was not unlocked",
    128: "you did not allow it",
}
_HEX = re.compile(rb"(?:[0-9a-f]{2})+")
_WRITTEN_AS_HEX = re.compile(r"^password: 0x", re.MULTILINE)


class MacKeychain(_CommandKeychain):
    """The login keychain, through ``security``."""

    title = "the macOS keychain"
    hint = (
        "over SSH the login keychain is locked: 'security unlock-keychain' unlocks it, or use "
        "the environment variable"
    )
    # `security` takes 4,095 characters of a line as one command, and the rest as another. The
    # secret is two for each byte, which leaves room for the rest of the command.
    limit = 1900

    def __init__(self, runner: Runner = subprocess.run, service: str = SERVICE) -> None:
        super().__init__(CommandRunner("security", "/usr/bin/security", runner=runner), service)

    def _read(self, name: str) -> bytes | None:
        done = self._ask("read", "find-generic-password", *self._names(name), "-w")
        if done.code == _MAC_NOT_FOUND:
            return None
        if done.code != 0:
            raise self._refused("read", self._why(done))
        shown = done.out.removesuffix(b"\n")
        return bytes.fromhex(shown.decode("ascii")) if self._is_hex(name, shown) else shown

    def _is_hex(self, name: str, shown: bytes) -> bool:
        """Whether ``shown`` is a secret's bytes in hexadecimal, which is how ``security``
        writes one with anything but plain ASCII in it, and does not say so. A secret can also
        look like that and be plain. Asked for the entry's details, it marks which."""
        if not _HEX.fullmatch(shown):
            return False
        done = self._ask("read", "find-generic-password", *self._names(name), "-g")
        if done.code != 0:  # its error has the secret in it, so is not repeated
            raise self._refused("read", _MAC_REFUSALS.get(done.code, f"exit code {done.code}"))
        return _WRITTEN_AS_HEX.search(done.err) is not None

    def _write(self, name: str, data: bytes) -> None:
        # In interactive mode the command itself, and so the secret, is read from standard
        # input. Hexadecimal needs no quotes, whatever is in it.
        command = ("add-generic-password", "-U", *self._names(name), "-X", data.hex())
        done = self._ask("write to", "-i", stdin=" ".join(command).encode("ascii") + b"\n")
        if done.code != 0:
            raise self._refused("write to", self._why(done))

    def _remove(self, name: str) -> bool:
        done = self._ask("write to", "delete-generic-password", *self._names(name))
        if done.code not in (0, _MAC_NOT_FOUND):
            raise self._refused("write to", self._why(done))
        return done.code == 0

    def _names(self, name: str) -> tuple[str, ...]:
        return "-s", self._service, "-a", name

    @staticmethod
    def _why(done: Exchange) -> str:
        said = " ".join(done.err.split())
        return _MAC_REFUSALS.get(done.code) or said or f"exit code {done.code}"


class SecretService(_CommandKeychain):
    """The Secret Service of a Linux desktop, through ``secret-tool``."""

    title = "the system keyring"
    hint = (
        "it needs secret-tool (libsecret-tools on Debian and Ubuntu, libsecret on Fedora and "
        "RHEL) and a keyring that is running and unlocked, such as GNOME Keyring: without "
        "them, use the environment variable"
    )
    limit = 8191  # secret-tool reads 8,192 bytes, and keeps what it read of a longer one

    def __init__(self, runner: Runner = subprocess.run, service: str = SERVICE) -> None:
        tool = CommandRunner("secret-tool", install_hint=self.hint, runner=runner)
        super().__init__(tool, service)

    def _read(self, name: str) -> bytes | None:
        done = self._ask("read", "lookup", *self._names(name))
        if done.code == 0:
            return done.out
        if done.err.strip():
            raise self._refused("read", self._why(done))
        return None  # it had nothing to say: there is no such secret

    def _write(self, name: str, data: bytes) -> None:
        label = f"--label={self._service}: {name}"
        done = self._ask("write to", "store", label, *self._names(name), stdin=data)
        if done.code != 0:
            raise self._refused("write to", self._why(done))

    def _remove(self, name: str) -> bool:
        if self._read(name) is None:
            return False
        done = self._ask("write to", "clear", *self._names(name))
        if done.code != 0:
            raise self._refused("write to", self._why(done))
        return True

    def _names(self, name: str) -> tuple[str, ...]:
        # The attributes the keyring packages of Python and Go use.
        return "service", self._service, "username", name

    @staticmethod
    def _why(done: Exchange) -> str:
        """Its own message, without what the libraries under it may write around that."""
        lines = done.err.splitlines()
        own = [line.removeprefix("secret-tool: ") for line in lines if line.startswith("secret-")]
        return " ".join(" ".join(own or lines).split()) or f"exit code {done.code}"


def open_keychain(*, platform: str = "", runner: Runner = subprocess.run) -> Keychain:
    """This operating system's store."""
    system = platform or sys.platform
    if system == "win32":
        from libre_devops_helpers.core import credential_manager  # Windows only

        return WindowsCredentials(credential_manager)
    return MacKeychain(runner) if system == "darwin" else SecretService(runner)


def find(
    environ: Mapping[str, str],
    variable: str,
    name: str | None,
    open_store: Callable[[], TokenStore] = open_keychain,
    command: SecretCommand | None = None,
) -> str:
    """A profile's secret: from ``variable``, else what ``command`` prints or the one kept as
    ``name``, when the profile gives either. Empty when it gives none, and an AuthError when it
    is not where the profile says."""
    value = environ.get(variable, "")
    if value and (name or command):
        shows = brand.command("secret list")
        log.info(
            "an environment variable is used, not the keychain or command the profile names: "
            "%s says so",
            shows,
        )
    if not value and command:
        return command.read()
    if value or not name:
        return value
    kept = open_store().load(name)
    if kept is None:
        raise AuthError(
            f"no secret is saved as {name!r}",
            hint=f"save it with {brand.command(f'secret set {name}')}, or set {variable}",
        )
    return kept
