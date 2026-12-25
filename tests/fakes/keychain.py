"""A fake keychain, and fakes of what the real ones are reached through.

The two commands act as their own source says they do, the parts that lose a secret
included: https://github.com/apple-oss-distributions/Security (``SecurityTool``) and
https://gitlab.gnome.org/GNOME/libsecret (``tool/secret-tool.c``). The tests in
``core/test_keychain.py`` run against the real ones too, where there are any.
"""

import contextlib
import shlex
import subprocess
from collections.abc import Iterator
from typing import Any

from libre_devops_helpers.core.token_store import MemoryStore


class FakeKeychain(MemoryStore):
    """A keychain for one test, holding ``saved``."""

    title = "the test keychain"

    def __init__(self, saved: dict[str, str] | None = None) -> None:
        super().__init__()
        self.asked: list[str] = []
        for name, value in (saved or {}).items():
            self.save(name, value)

    def load(self, key: str) -> str | None:
        self.asked.append(key)
        return super().load(key)


class FakeCredentialManager:
    """Windows' calls (see core.credential_manager), over a dictionary. It mixes up the first
    ``mixes_up`` changes: each is right when it is read at once, and undone when it settles."""

    def __init__(self, *, broken: bool = False, mixes_up: int = 0) -> None:
        self.kept: dict[str, tuple[str, bytes]] = {}
        self.broken = broken
        self.mixes_up = mixes_up
        self._before: dict[str, tuple[str, bytes]] | None = None
        self.held: str | None = None  # the lock that is held now
        self.calls: list[tuple[str, str | None]] = []  # each call, and the lock it was under

    @contextlib.contextmanager
    def turn(self, name: str) -> Iterator[None]:
        assert self.held is None
        self.held = name
        try:
            yield
        finally:
            self.held = None

    def settle(self) -> None:
        self.calls.append(("settle", self.held))
        if self._before is not None:
            self.kept, self._before = self._before, None

    def _change(self) -> None:
        if self.mixes_up:
            self.mixes_up -= 1
            self._before = dict(self.kept)

    def _check(self, call: str) -> None:
        self.calls.append((call, self.held))
        if self.broken:
            raise OSError(1312, "A specified logon session does not exist.")

    def read(self, target: str) -> bytes | None:
        self._check("read")
        return self.kept[target][1] if target in self.kept else None

    def write(self, target: str, user: str, blob: bytes) -> None:
        self._check("write")
        if len(blob) > 2560:
            raise OSError(1783, "The stub received bad data.")
        self._change()
        self.kept[target] = (user, blob)

    def delete(self, target: str) -> bool:
        self._check("delete")
        self._change()
        return self.kept.pop(target, None) is not None


class FakeCommand:
    """Stands in for ``subprocess.run``: ``answer`` says how the command ends. ``calls`` are
    the arguments and the standard input of each run."""

    def __init__(self) -> None:
        self.calls: list[tuple[list[str], bytes]] = []

    def __call__(self, cmd: list[str], **options: Any) -> subprocess.CompletedProcess[bytes]:
        assert "text" not in options
        assert "encoding" not in options
        args, stdin = list(cmd[1:]), options["input"]
        self.calls.append((args, stdin))
        code, out, err = self.answer(args, stdin)
        return subprocess.CompletedProcess(cmd, code & 0xFF, out, err)

    def answer(self, args: list[str], stdin: bytes) -> tuple[int, bytes, bytes]:
        raise NotImplementedError


class FakeSecurity(FakeCommand):
    """macOS's ``security``. ``refuses`` is an error of the keychain's own to end with."""

    NOT_FOUND = -25300
    DUPLICATE = -25299
    LOCKED = -25308
    LINE = 4095  # what it reads of a line before it takes the rest for another command

    def __init__(self, *, refuses: int = 0) -> None:
        super().__init__()
        self.kept: dict[tuple[str, str], bytes] = {}
        self.refuses = refuses

    def answer(self, args: list[str], stdin: bytes) -> tuple[int, bytes, bytes]:
        if args != ["-i"]:
            return self._run(args)
        code, err = 0, b""
        for line in stdin.decode("ascii").splitlines():
            for start in range(0, len(line), self.LINE):
                command = shlex.split(line[start : start + self.LINE])
                code, _, said = self._run(command)
                err += said + (f"{command[0]}: returned {code}\n".encode() if code else b"")
        return code, b"", err

    def _run(self, args: list[str]) -> tuple[int, bytes, bytes]:
        actions = {
            "add-generic-password": self._add,
            "find-generic-password": self._find,
            "delete-generic-password": self._delete,
        }
        if args[0] not in actions:
            return 1, b"", f'security: unknown command "{args[0]}"\n'.encode()
        given, flags, rest = {}, set(), args[1:]
        while rest:
            option = rest.pop(0)
            if option in ("-s", "-a", "-X") or (option == "-w" and args[0].startswith("add")):
                given[option] = rest.pop(0)
            else:
                flags.add(option)
        return actions[args[0]]((given["-s"], given["-a"]), given, flags)

    def _add(self, key, given, flags) -> tuple[int, bytes, bytes]:
        if self.refuses:
            return self.refuses, b"", b"security: SecKeychainItemCreateFromContent: refused\n"
        if key in self.kept and "-U" not in flags:
            return self.DUPLICATE, b"", b"security: The specified item already exists.\n"
        self.kept[key] = bytes.fromhex(given["-X"]) if "-X" in given else given["-w"].encode()
        return 0, b"", b""

    def _find(self, key, given, flags) -> tuple[int, bytes, bytes]:
        if key not in self.kept and not self.refuses:
            return self.NOT_FOUND, b"", b"security: The specified item could not be found.\n"
        if self.refuses:
            return self.refuses, b"", b""  # it says nothing of why
        secret = self.kept[key]
        if "-w" in flags:
            return 0, (secret if _printable(secret) else secret.hex().encode()) + b"\n", b""
        return 0, b'keychain: "login.keychain-db"\n', b"password: " + _shown(secret) + b"\n"

    def _delete(self, key, given, flags) -> tuple[int, bytes, bytes]:
        if self.refuses:
            return self.refuses, b"", b""
        if self.kept.pop(key, None) is None:
            return self.NOT_FOUND, b"", b"security: The specified item could not be found.\n"
        return 0, b"password has been deleted.\n", b""


def _printable(secret: bytes) -> bool:
    return all(0x20 <= byte <= 0x7E for byte in secret)


def _shown(secret: bytes) -> bytes:
    """A secret as ``security -g`` writes it: in hexadecimal first when it is not all plain."""
    plain = [0x20 <= byte <= 0x7E and byte != 0x5C for byte in secret]
    text = "".join(
        chr(byte) if ok else f"\\{byte:03o}" for byte, ok in zip(secret, plain, strict=True)
    )
    quoted = f'"{text}"' if any(plain) else ""
    return (quoted if all(plain) else f"0x{secret.hex().upper()}  {quoted}").encode()


class FakeSecretTool(FakeCommand):
    """libsecret's ``secret-tool``. ``broken`` is what it says of a keyring out of reach."""

    BUFFER = 8192  # it reads this much, says so when that is not all, and keeps what it read

    def __init__(self, *, broken: str = "") -> None:
        super().__init__()
        self.kept: dict[tuple[str, ...], bytes] = {}
        self.broken = broken

    def answer(self, args: list[str], stdin: bytes) -> tuple[int, bytes, bytes]:
        if self.broken:
            return 1, b"", f"secret-tool: {self.broken}\n".encode()
        action, *names = args
        if action == "store":
            label, *names = names
            assert label.startswith("--label=")
            self.kept[tuple(names)] = stdin[: self.BUFFER]
            long = len(stdin) >= self.BUFFER
            return 0, b"", b"secret-tool: password is too long\n" if long else b""
        if action == "clear":
            return (0 if self.kept.pop(tuple(names), None) is not None else 1), b"", b""
        found = self.kept.get(tuple(names))
        return (0, found, b"") if found is not None else (1, b"", b"")
