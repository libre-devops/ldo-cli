"""A secret that another program prints: a profile's ``password_command``, and its like.

A password manager, a vault or a script can keep a secret, and a profile says how to ask it:
``password_command = ["op", "read", "op://Work/ServiceNow/password"]``. The command is run when
the secret is needed. What it prints is used, and kept nowhere.

A config file that can name a command can start any program, so:

- only your own config file can (``config_path.require_own_config``);
- the program gets the words as they are, with no shell to read them;
- it is found on ``PATH``, or given in full, and never taken from the current folder.

The command must print the secret and nothing else, on one line, or it is an error: a password
manager that is locked must not have its complaint sent somewhere as a password. The secret is
never shown or logged, and no error repeats what was printed.
"""

from __future__ import annotations

import logging
import os
import subprocess
import sys
import threading
import time
import unicodedata
from collections.abc import Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath
from typing import IO

from libre_devops_helpers.core import brand, network
from libre_devops_helpers.core.config_path import require_own_config
from libre_devops_helpers.core.errors import AuthError, ConfigError
from libre_devops_helpers.core.process import find_program, program_at

log = logging.getLogger(__name__)

# How long a command has, in seconds, as a person may have a password to type into it, and
# after how long they are told what is being waited for.
TIME_LIMIT = 120.0
TELL_AFTER = 10.0
# How long one that is told to stop has to put the terminal back as it was, and how long its
# output is waited for once it has ended.
_A_MOMENT = 1.0
# The most bytes read of what it prints: no password or token is as long.
SIZE_LIMIT = 65536
# Set for the command, so that one which runs this tool again cannot go round for ever.
INSIDE = brand.env_var("SECRET_COMMAND")
# What cmd.exe can change in a batch file's arguments, even inside quotes.
_CMD_CHANGES = '"%!^'


@dataclass(frozen=True)
class SecretCommand:
    """A command that prints a secret, as a profile gives it."""

    setting: str  # the key that gives it, such as password_command
    words: tuple[str, ...] = field(repr=False)  # the program, then each of its arguments
    config: Path | None = None  # the config file it is in; None when a library caller gives it

    def read(self) -> str:
        """Run the command, and give the secret it prints: an AuthError when it prints none."""
        if os.environ.get(INSIDE):
            raise AuthError(
                f"{self.setting} is not run, as this is already inside a command like it",
                hint="give the profile that command uses its secret in the keychain, or in an "
                "environment variable",
            )
        program = self.program()
        name = self.program_name
        output, code = self._run(program, name)
        if len(output) > SIZE_LIMIT:
            raise self._refused(name, "it is too long")
        if code != 0:
            how = f"ended with exit code {code}" if code > 0 else f"was stopped by signal {-code}"
            raise AuthError(
                f"{name} {how}, so {self.setting} gave no secret",
                hint=f"any message above this one is from {name}: check that it works by itself",
            )
        try:
            return secret_in(output)
        except ValueError as exc:
            raise self._refused(name, str(exc)) from None

    @property
    def program_name(self) -> str:
        """The program's name, as the profile has it. Show it only once ``program`` has found it:
        until then it may be the secret, put here by mistake."""
        return Path(self.words[0]).name

    def program(self) -> str:
        """The program the command starts, in full: a ConfigError when it would not be run. It
        is not run to find out."""
        if self.config is not None:
            require_own_config(self.config, self.setting)
        first = Path(self.words[0])
        if first.is_absolute():
            found = program_at(first)
        elif first.name == self.words[0]:
            found = find_program(first.name)
        else:
            raise ConfigError(
                f"{self.setting} must start with a program's name, or its full path",
                hint="nothing in it is expanded: write '~' and variables out in full",
            )
        if found is None:
            raise ConfigError(
                f"the program that {self.setting} starts with was not found",
                hint="check that it is installed and on PATH, or give its full path; a script is "
                "started by the program that runs it",
            )
        try:
            command_line(found, self.words[1:])
        except ValueError as exc:
            raise ConfigError(
                f"{self.setting} cannot be run: {exc}",
                hint="a program that ends in .exe takes any word: pwsh, say, to run a script of "
                "yours",
            ) from None
        return found

    def _run(self, program: str, name: str) -> tuple[bytes, int]:
        """What the command writes to stdout, and its exit code. The terminal is its own
        meanwhile, so it can ask for what it needs and say what is wrong."""
        log.debug("running %s for %s", name, self.setting)
        try:
            # The program is the one your own config file names, and no shell reads the words.
            running = subprocess.Popen(  # noqa: S603
                command_line(program, self.words[1:]),
                bufsize=0,
                # What is piped in to this tool is not the command's to read.
                stdin=None if _on_a_terminal() else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                env=_environment(),
            )
        except OSError as exc:
            raise AuthError(
                f"{name} could not be run for {self.setting}: {exc.strerror or exc}",
                hint=f"check that {name} works by itself",
            ) from None
        output = bytearray()
        try:
            self._wait(running, output, name)
        finally:
            _stop(running)
        return bytes(output), running.returncode

    def _wait(self, running: subprocess.Popen[bytes], output: bytearray, name: str) -> None:
        """Read what the command writes into ``output``, until it has ended or has written more
        than a secret can be: an AuthError when it takes too long."""
        reader = threading.Thread(target=_drain, args=(running.stdout, output), daemon=True)
        reader.start()
        started, told = time.monotonic(), False
        while running.poll() is None and len(output) <= SIZE_LIMIT:
            waited = time.monotonic() - started
            if waited > TIME_LIMIT:
                raise AuthError(
                    f"{name} did not end in {TIME_LIMIT:g} seconds, so {self.setting} gave no "
                    "secret",
                    hint=f"run {name} by itself to see what it waits for",
                )
            if waited > TELL_AFTER and not told:
                log.warning("waiting for %s, which %s runs", name, self.setting)
                told = True
            # Short waits, since Ctrl+C is not seen during one on Windows.
            reader.join(0.1)
            if not reader.is_alive():
                with suppress(subprocess.TimeoutExpired):
                    running.wait(0.1)
        # What it wrote is there to be read once it has ended. The end of the output may not be:
        # something that it started, and left running, can hold that open.
        reader.join(_A_MOMENT)

    def _refused(self, name: str, why: str) -> AuthError:
        return AuthError(
            f"what {name} printed is not taken for a secret: {why}",
            hint=f"{self.setting} must print the secret and nothing else, on one line",
        )


def secret_in(printed: bytes) -> str:
    """The secret in what a command printed, which is all of it but the line ending: a
    ValueError, saying why, for anything that is not one line of text."""
    try:
        text = printed.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ValueError("it is not UTF-8 text") from None
    text = text.removesuffix("\n").removesuffix("\r")
    if not text:
        raise ValueError("there is nothing in it")
    if "\n" in text or "\r" in text:
        raise ValueError("it is more than one line")
    if any(unicodedata.category(character) == "Cc" for character in text):
        raise ValueError("it has a control character in it")
    return text


def command_line(program: str, words: Sequence[str]) -> list[str] | str:
    """What starts ``program`` with ``words``. A ValueError for a word that would not reach it
    as it is, which only a Windows batch file has."""
    if sys.platform == "win32" and program.lower().endswith((".bat", ".cmd")):
        # The system's own cmd.exe, as Windows would start by itself, but with /d: what a person
        # has it run first (AutoRun) could print something. /s takes off the outer quotes only.
        system = os.environ.get("SYSTEMROOT") or r"C:\Windows"
        return rf'"{system}\System32\cmd.exe" /d /s /c "{batch_command_line(program, words)}"'
    return [program, *words]


def batch_command_line(program: str, words: Sequence[str]) -> str:
    """What cmd.exe is given to run a Windows batch file with ``words``. Inside quotes it leaves
    all but a few characters alone: a ValueError for a word with one."""
    for word in words:
        if any(character in _CMD_CHANGES or character < " " for character in word):
            raise ValueError(
                f"Windows runs {PureWindowsPath(program).name} through cmd.exe, which can change "
                f"{' '.join(_CMD_CHANGES)} and line breaks in a word"
            )
    return " ".join(_quoted(word) for word in (program, *words))


def _quoted(word: str) -> str:
    # A backslash before the closing quote is doubled, or the program would take that quote for
    # one of the word's own.
    ending = "\\" * (len(word) - len(word.rstrip("\\")))
    return f'"{word}{ending}"'


def _environment() -> dict[str, str]:
    """This tool's own environment, with the proxy and certificates of the config file, as the
    Azure CLI gets them, and a mark that says what this is."""
    env = {**os.environ, **network.subprocess_env(), INSIDE: "1"}
    if sys.platform == "win32":
        # A batch file then finds what it runs on PATH, and not in the current folder first.
        env["NoDefaultCurrentDirectoryInExePath"] = "1"
    return env


def _on_a_terminal() -> bool:
    try:
        return sys.stdin.isatty()
    except (AttributeError, ValueError):  # there is no stdin, or it is closed
        return False


def _drain(pipe: IO[bytes], output: bytearray) -> None:
    """Read ``pipe`` into ``output``, to its end or past the most a secret can be."""
    with pipe:
        while len(output) <= SIZE_LIMIT and (part := pipe.read(4096)):
            output += part


def _stop(running: subprocess.Popen[bytes]) -> None:
    """Stop a command that has not ended. It has a moment to end by itself first, since the
    Ctrl+C that stops this tool reaches it too, and it may have the terminal's settings to put
    back."""
    for stop in (running.poll, running.terminate, running.kill):
        stop()
        with suppress(subprocess.TimeoutExpired):
            running.wait(_A_MOMENT)
            return
