"""What becomes of a command that is told to stop: by ``timeout``, by a CI runner, or by closing
the terminal it runs in."""

from __future__ import annotations

import signal
from collections.abc import Iterator
from contextlib import contextmanager
from types import FrameType

# Left alone, each ends the program there and then. Windows has no SIGHUP.
_STOPS = [getattr(signal, name) for name in ("SIGTERM", "SIGHUP") if hasattr(signal, name)]


@contextmanager
def clearing_up() -> Iterator[None]:
    """For as long as the ``with`` lasts, a signal to stop raises SystemExit, so that a command
    removes the copies it works on before it ends, as it does after Ctrl-C. The exit code is 128
    and the signal's number, which is what a shell calls a program that a signal ended. A signal
    that is ignored, as nohup has it, stays ignored."""
    taken = [number for number in _STOPS if signal.getsignal(number) == signal.SIG_DFL]
    for number in taken:
        signal.signal(number, _stop)
    try:
        yield
    finally:
        for number in taken:
            signal.signal(number, signal.SIG_DFL)


def _stop(number: int, _frame: FrameType | None) -> None:
    raise SystemExit(128 + number)
