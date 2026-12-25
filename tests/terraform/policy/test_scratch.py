"""The folder the copies go in."""

import os
import shutil
import signal
import subprocess
import sys
import tempfile
from types import SimpleNamespace

import pytest

from fakes.clock import FakeClock
from libre_devops_helpers.core.errors import CommandError
from libre_devops_helpers.terraform.policy import scratch as module
from libre_devops_helpers.terraform.policy.scratch import running, scratch


@pytest.fixture
def temporary(tmp_path, monkeypatch):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    return tmp_path


def stopped_by(error, programs=False):
    with scratch(programs=programs):
        raise error


def test_it_goes_at_the_end_whatever_happens(temporary):
    with scratch() as folder:
        (folder / "in").mkdir()
        (folder / "in" / "it.txt").write_text("x", encoding="utf-8")
        assert folder.parent == temporary
        assert folder.name.startswith("ldo-tfpolicy-")
    assert list(temporary.iterdir()) == []
    for stopped in (KeyboardInterrupt, SystemExit):  # by Ctrl-C, and by another signal
        with pytest.raises(stopped):
            stopped_by(stopped, programs=True)
        assert list(temporary.iterdir()) == []


@pytest.mark.parametrize(
    "problem",
    [OSError(28, "No space left on device"), PermissionError(13, "Permission denied", "plugin")],
    ids=["no-room", "not-readable"],
)
def test_a_copy_that_cannot_be_made_is_an_error_that_says_what_to_check(temporary, problem):
    with pytest.raises(CommandError) as raised:
        stopped_by(problem)
    assert str(raised.value) == f"cannot work on a copy of the policies: {problem}"
    assert "can be read" in raised.value.hint
    assert "TMPDIR" in raised.value.hint
    assert list(temporary.iterdir()) == []


@pytest.fixture
def start():
    """Starts a program, which is stopped at the end of the test whatever came of it."""
    started = []

    def start_program(*command):
        try:
            started.append(subprocess.Popen(command))
        except PermissionError:
            pytest.skip("nothing may run from the temporary folder here")
        return started[-1]

    yield start_program
    for program in started:
        program.kill()
        program.wait()


@pytest.mark.skipif(sys.platform != "linux", reason="runs a program from a copy of its file")
def test_what_still_runs_from_it_is_stopped_and_nothing_else(temporary, start):
    with scratch(programs=True) as folder:
        copy = shutil.copy(shutil.which("sleep"), folder / "sleep")
        inside = start(copy, "60")
        # One from elsewhere, though the folder is on its command line.
        outside = start(sys.executable, "-c", "import time; time.sleep(60)", str(folder))
        assert inside.poll() is None
    assert inside.wait(timeout=10) == -signal.SIGKILL
    assert outside.poll() is None


def test_a_program_that_is_stopped_is_waited_for_but_not_for_ever(temporary, monkeypatch):
    stopped, clock = [], FakeClock()
    monkeypatch.setattr(module, "time", SimpleNamespace(monotonic=clock, sleep=clock.sleep))
    monkeypatch.setattr(os, "kill", lambda number, _signal: stopped.append(number))
    with scratch(programs=True) as folder:
        plugin = (7, str(folder / "plugin"))
        looks = iter([[plugin, (8, "/usr/bin/other")], [plugin], []])
        monkeypatch.setattr(module, "running", lambda: next(looks))
    assert stopped == [7, 7]
    assert list(looks) == []
    with scratch(programs=True) as folder:
        monkeypatch.setattr(module, "running", lambda: [(9, str(folder))])
    assert set(stopped) == {7, 9}
    assert 5 < clock.now < 6
    assert list(temporary.iterdir()) == []


def test_what_runs_is_listed_by_what_the_system_has(tmp_path):
    asked = []

    def runner(cmd, **options):
        asked.append(cmd[0])
        return subprocess.CompletedProcess(
            cmd, 0, "  12 /tmp/a folder/plugin\n 4\nId Path\n\n34 C:\\plugin.exe\n", ""
        )

    def which(name):
        return f"/found/{name}"

    found = [(12, "/tmp/a folder/plugin"), (34, "C:\\plugin.exe")]
    assert running("darwin", which=which, runner=runner) == found
    assert running("win32", which=which, runner=runner) == found
    # By its full path, so that Windows does not start one from the current folder.
    assert asked == ["/found/ps", "/found/powershell"]

    def missing(cmd, **options):
        raise FileNotFoundError(2, "No such file or directory")

    assert running("darwin", which=which, runner=missing) == []
    assert running("win32", which=lambda name: None, runner=runner) == []
    assert len(asked) == 2


@pytest.mark.skipif(sys.platform == "win32", reason="making links needs privileges on Windows")
def test_linux_keeps_the_path_of_each_program_in_a_link(tmp_path):
    for number, path in ((7, "/tmp/here/plugin"), (8, None)):
        (tmp_path / str(number)).mkdir()
        if path:
            (tmp_path / str(number) / "exe").symlink_to(path)
    (tmp_path / "version").write_text("", encoding="utf-8")
    assert sorted(running("linux", proc=tmp_path)) == [(7, "/tmp/here/plugin"), (8, "")]
