"""A folder to work on copies in, so that no check changes a policy or a test."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from pathlib import Path

from libre_devops_helpers.core import brand
from libre_devops_helpers.core.errors import CommandError
from libre_devops_helpers.core.process import Runner, find_program

# Where Linux keeps what every running program was started from, and what lists it elsewhere.
_PROC = Path("/proc")
_PS = ["ps", "-axww", "-o", "pid=,comm="]
_POWERSHELL = [
    "powershell",
    "-NoProfile",
    "-NonInteractive",
    "-Command",
    "Get-Process | ForEach-Object { '{0} {1}' -f $_.Id, $_.Path }",
]
# How many seconds a program that is stopped may take to go.
_GOING = 5


@contextmanager
def scratch(*, programs: bool = False) -> Iterator[Path]:
    """An empty folder, for as long as the ``with`` lasts: it goes at the end, whatever
    happens. A CommandError when a copy cannot be made there, as on a full disk.

    With ``programs``, those still running from it are stopped before it goes: tfpolicy leaves
    the plugins it starts running, and Windows removes no file of a program that runs.
    """
    prefix = f"{brand.COMMAND}-tfpolicy-"
    try:
        with tempfile.TemporaryDirectory(prefix=prefix, ignore_cleanup_errors=True) as folder:
            try:
                yield Path(folder)
            finally:
                if programs:
                    _stop_programs(Path(folder).name)
    except OSError as exc:
        raise CommandError(
            f"cannot work on a copy of the policies: {exc}",
            hint="check that it can be read, and that the folder TMPDIR names has room for it",
        ) from None


def _stop_programs(name: str) -> None:
    """Stop the programs that run from the scratch folder called ``name``, and no other, and
    wait for them to go, which takes a moment on Windows. The name is made up for each such
    folder, so nothing else has it in its path."""
    until = time.monotonic() + _GOING
    while left := [number for number, path in running() if name in path]:
        for number in left:
            with suppress(OSError):  # it has ended by itself
                os.kill(number, getattr(signal, "SIGKILL", signal.SIGTERM))
        if time.monotonic() > until:
            return
        time.sleep(0.05)


def running(
    platform: str = sys.platform,
    *,
    proc: Path = _PROC,
    which: Callable[[str], str | None] = find_program,
    runner: Runner = subprocess.run,
) -> list[tuple[int, str]]:
    """The programs that are running, each by its id and the path it was started from, as far
    as this system tells."""
    if platform == "linux":
        return [(int(folder.name), _started_from(folder)) for folder in proc.glob("[0-9]*")]
    name, *words = _POWERSHELL if platform == "win32" else _PS
    # By its full path: by its name alone, Windows would look in the current folder first.
    program = which(name)
    if program is None:  # there is nothing here to list them with
        return []
    listing = [program, *words]
    try:
        said = runner(listing, capture_output=True, encoding="utf-8", errors="replace", check=False)
    except OSError:
        return []
    lines = [line.split(maxsplit=1) for line in (said.stdout or "").splitlines()]
    return [(int(line[0]), line[1]) for line in lines if len(line) == 2 and line[0].isdigit()]


def _started_from(folder: Path) -> str:
    """The path a program was started from, by its ``folder`` in /proc: nothing for one that
    has ended since, or is another user's."""
    with suppress(OSError):
        return os.readlink(folder / "exe")
    return ""
