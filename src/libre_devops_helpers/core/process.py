"""Run an external command line tool: checked exit codes, a timeout, readable errors.

Vendor layers build on ``CommandRunner`` for their own tools (the Azure CLI today),
supplying how that tool's errors read and what to suggest. Output is returned to the
caller but never logged, because it can hold a token.
"""

from __future__ import annotations

import itertools
import json
import logging
import os
import subprocess
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from libre_devops_helpers.core import colour
from libre_devops_helpers.core.errors import CommandError

log = logging.getLogger(__name__)

Runner = Callable[..., "subprocess.CompletedProcess[str]"]
# What Windows takes for a program when PATHEXT does not say.
_ENDINGS = ".com;.exe;.bat;.cmd"


def find_program(name: str) -> str | None:
    """Where the program called ``name`` is, in full, or None when ``PATH`` does not lead to it.

    ``shutil.which`` looks in the current folder too, and on Windows it looks there first: a file
    left in a folder you work in, such as a cloned repository, would run in place of the program.
    Only the folders that ``PATH`` gives in full are looked in here.
    """
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        folder = Path(entry.strip('"'))  # Windows allows quotes around one
        if folder.is_absolute() and (found := program_at(folder / name)):
            return found
    return None


def program_at(path: Path) -> str | None:
    """``path`` when a program is there, with the ending Windows lets a name go without, or
    None."""
    endings = [""]
    if sys.platform == "win32":
        listed = os.environ.get("PATHEXT", _ENDINGS).lower().split(";")
        known = [ending for ending in listed if ending]
        if path.suffix.lower() not in known:
            endings = known
    for ending in endings:
        program = f"{path}{ending}"
        if os.path.isfile(program) and os.access(program, os.X_OK):
            return program
    return None


@dataclass(frozen=True)
class Outcome:
    """How a command ended: its exit ``code``, and what it wrote to stdout (``out``) and to
    stderr (``err``), without the colour that some tools write even to a pipe."""

    code: int
    out: str
    err: str = ""

    @property
    def text(self) -> str:
        """All it wrote: stdout, then stderr. Read as one stream, their lines could mix."""
        return "\n".join(part for part in (self.out, self.err) if part)


@dataclass(frozen=True)
class Exchange:
    """How a command that handles a secret ended: its exit ``code``, the bytes it wrote to
    stdout (``out``, left out when this is shown), and its stderr (``err``)."""

    code: int
    out: bytes = field(repr=False)
    err: str = field(default="", repr=False)


class CommandRunner:
    """Runs one executable, found on ``PATH`` by ``name`` unless ``executable`` is given.

    ``runner`` defaults to ``subprocess.run``; tests pass a fake so nothing real runs.
    Subclasses override ``clean_stderr`` and ``hint_for`` for their tool, and
    ``error_type`` for a more specific error.
    """

    error_type: type[CommandError] = CommandError
    # Non-interactive commands are bounded. Interactive ones wait on a person, so are not.
    timeout_seconds = 120

    def __init__(
        self,
        name: str,
        executable: str | None = None,
        *,
        install_hint: str | None = None,
        runner: Runner = subprocess.run,
    ) -> None:
        self.name = name
        self._executable = executable
        self._install_hint = install_hint
        self._runner = runner

    @property
    def executable(self) -> str:
        """Path to the tool, resolved on first use so importing never requires it."""
        if self._executable is None:
            found = find_program(self.name)
            if found is None:
                raise self.error_type(f"'{self.name}' is not on PATH", hint=self._install_hint)
            self._executable = found
        return self._executable

    def run(
        self, *args: str, interactive: bool = False, env: Mapping[str, str] | None = None
    ) -> str:
        """Run the tool with ``args`` and return stdout. Raises on a non-zero exit.

        ``interactive`` connects the terminal instead of capturing output.
        """
        try:
            result = self._start(
                args,
                timeout=None if interactive else self.timeout_seconds,
                env=env,
                capture_output=not interactive,
                text=True,
            )
        except OSError as exc:
            raise self.error_type(f"cannot run {self._label(args)}: {exc}") from None
        if result.returncode != 0:
            detail = self.clean_stderr(result.stderr) or f"exit code {result.returncode}"
            raise self.error_type(
                f"{self._label(args)} failed: {detail}", hint=self.hint_for(detail)
            )
        return result.stdout or ""

    def attempt(self, *args: str, env: Mapping[str, str] | None = None) -> Outcome:
        """Run the tool with ``args`` and say how it ended, whatever its exit code, for one
        whose exit code is its answer. Raises only when it gave none: it could not be run, took
        too long, or was stopped."""
        result = self._ended(args, env=env, encoding="utf-8", errors="replace")
        return Outcome(result.returncode, _plain(result.stdout), _plain(result.stderr))

    def exchange(self, *args: str, stdin: bytes = b"") -> Exchange:
        """``attempt``, for a tool that is given a secret, or gives one: ``stdin`` is what it
        reads, and its stdout is the bytes it wrote, with nothing decoded, stripped or logged."""
        result = self._ended(args, input=stdin)
        return Exchange(result.returncode, result.stdout, result.stderr.decode("utf-8", "replace"))

    def _ended(
        self, args: tuple[str, ...], *, env: Mapping[str, str] | None = None, **options: Any
    ) -> subprocess.CompletedProcess[Any]:
        """Run the tool to an end of its own: an error when it had none."""
        try:
            result = self._start(
                args, timeout=self.timeout_seconds, env=env, capture_output=True, **options
            )
        except OSError as exc:
            raise self._not_run(exc.strerror or str(exc)) from None
        if result.returncode < 0:
            raise self._not_run(f"it was stopped by signal {-result.returncode}")
        return result

    def _not_run(self, why: str) -> CommandError:
        return self.error_type(
            f"{self.name} could not be run: {why}", hint=f"check that {self.name} works by itself"
        )

    def _start(
        self,
        args: tuple[str, ...],
        *,
        timeout: int | None,
        env: Mapping[str, str] | None,
        **options: Any,
    ) -> subprocess.CompletedProcess[str]:
        """Run the tool to its end, with ``env`` added to this program's own: an error when it
        takes too long."""
        log.debug("running %s", " ".join([self.name, *args]))
        whole = {**os.environ, **env} if env else None
        try:
            return self._runner(
                [self.executable, *args], timeout=timeout, check=False, env=whole, **options
            )
        except subprocess.TimeoutExpired:
            raise self.error_type(
                f"{self._label(args)} timed out after {self.timeout_seconds}s"
            ) from None

    def _label(self, args: tuple[str, ...]) -> str:
        """The tool and its subcommand, without the options after them."""
        return " ".join(
            [self.name, *itertools.takewhile(lambda arg: not arg.startswith("-"), args)]
        )

    def run_json(self, *args: str) -> Any:
        """Run the tool and parse its stdout as JSON (None for no output)."""
        out = self.run(*args).strip()
        if not out:
            return None
        try:
            return json.loads(out)
        except json.JSONDecodeError:
            raise self.error_type(f"{self.name} {' '.join(args[:2])} did not return JSON") from None

    def clean_stderr(self, stderr: str | None) -> str:
        """The error message from stderr, on one line."""
        return " ".join(line.strip() for line in (stderr or "").splitlines() if line.strip())[:1000]

    def hint_for(self, detail: str) -> str | None:
        """A next step for a failed command, when the message points to one."""
        return None


def _plain(text: str | None) -> str:
    """What a tool wrote to one stream, without colour or blank lines around it."""
    return colour.strip(text or "").strip("\r\n")
