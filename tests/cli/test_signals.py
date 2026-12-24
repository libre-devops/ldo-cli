"""What becomes of a command that is told to stop."""

import signal
from contextlib import contextmanager

import pytest

from libre_devops_helpers.cli.signals import clearing_up


@pytest.fixture(params=["SIGTERM", "SIGHUP"])
def number(request):
    """A signal to stop, which does what the system makes of it until a test says otherwise."""
    found = getattr(signal, request.param, None)
    if found is None:
        pytest.skip("Windows has no SIGHUP")
    before = signal.signal(found, signal.SIG_DFL)
    yield found
    signal.signal(found, before)


def test_a_command_that_is_told_to_stop_clears_up_first(number):
    cleared = []

    @contextmanager
    def something_made():
        try:
            yield
        finally:
            cleared.append(number)

    with pytest.raises(SystemExit) as caught, clearing_up(), something_made():
        signal.raise_signal(number)
    assert (caught.value.code, cleared) == (128 + number, [number])
    assert signal.getsignal(number) == signal.SIG_DFL


def test_a_signal_that_is_ignored_stays_ignored(number):
    signal.signal(number, signal.SIG_IGN)
    with clearing_up():
        signal.raise_signal(number)
    assert signal.getsignal(number) == signal.SIG_IGN
