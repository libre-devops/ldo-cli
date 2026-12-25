import os
import subprocess
import sys

import pytest

from fakes.process import FakeRunner
from libre_devops_helpers.core.errors import CommandError
from libre_devops_helpers.core.process import CommandRunner, Outcome, find_program, program_at


def runner(respond, **options) -> tuple[CommandRunner, FakeRunner]:
    fake = FakeRunner(respond)
    return CommandRunner("terraform", "/usr/bin/terraform", runner=fake, **options), fake


def test_run_returns_stdout_and_bounds_the_command():
    tool, fake = runner(lambda args: (0, "Terraform v1.9.0\n", ""))
    assert tool.run("version").startswith("Terraform")
    assert fake.calls == [["version"]]
    assert fake.kwargs[0]["timeout"] == CommandRunner.timeout_seconds
    assert fake.kwargs[0]["capture_output"] is True


def test_interactive_commands_are_not_bounded_or_captured():
    tool, fake = runner(lambda args: (0, "", ""))
    tool.run("login", interactive=True)
    assert fake.kwargs[0]["timeout"] is None
    assert fake.kwargs[0]["capture_output"] is False


def test_a_failure_carries_the_cleaned_stderr_and_the_command_label():
    tool, _ = runner(lambda args: (1, "", "\nError: Invalid provider\n\n  on main.tf line 3\n"))
    with pytest.raises(CommandError) as caught:
        tool.run("validate", "-json")
    assert (
        str(caught.value) == "terraform validate failed: Error: Invalid provider on main.tf line 3"
    )


def test_run_json_parses_output_and_reports_non_json():
    tool, _ = runner(lambda args: (0, '{"valid": true}', ""))
    assert tool.run_json("validate", "-json") == {"valid": True}
    tool, _ = runner(lambda args: (0, "not json", ""))
    with pytest.raises(CommandError, match="did not return JSON"):
        tool.run_json("show")


def test_an_attempt_gives_the_exit_code_and_each_stream_without_colour():
    tool, fake = runner(
        lambda args: (3, "\x1b[1mchecked\x1b[0m\n", "\n  \x1b[31mError: no\x1b[0m\n\n")
    )
    outcome = tool.attempt("validate", "-json")
    assert outcome == Outcome(3, "checked", "  Error: no")
    assert outcome.text == "checked\n  Error: no"  # all of the one, then all of the other
    assert fake.calls == [["validate", "-json"]]
    assert fake.kwargs[0]["capture_output"] is True
    assert fake.kwargs[0]["timeout"] == CommandRunner.timeout_seconds
    assert fake.kwargs[0]["env"] is None  # this program's own
    tool.attempt("validate", env={"PWD": "/module"})
    assert fake.kwargs[1]["env"] == {**os.environ, "PWD": "/module"}
    quiet, _ = runner(lambda args: (0, None, None))
    assert quiet.attempt("fmt") == Outcome(0, "")
    assert (Outcome(1, "").text, Outcome(1, "", "no").text) == ("", "no")


@pytest.mark.parametrize(
    ("problem", "why"),
    [
        (PermissionError(13, "Permission denied"), "Permission denied"),
        (OSError(8, "Exec format error"), "Exec format error"),
        (OSError("no words of the system"), "no words of the system"),
    ],
)
def test_a_tool_that_is_there_but_cannot_start_is_an_error(problem, why):
    def refuse(cmd, **kwargs):
        raise problem

    tool = CommandRunner("terraform", "/usr/bin/terraform", runner=refuse)
    with pytest.raises(CommandError) as raised:
        tool.attempt("fmt", "-recursive")
    assert str(raised.value) == f"terraform could not be run: {why}"
    assert raised.value.hint == "check that terraform works by itself"
    with pytest.raises(CommandError, match=f"cannot run terraform fmt: .*{why}"):
        tool.run("fmt", "-recursive")


def test_an_attempt_that_was_stopped_gave_no_answer():
    stopped, _ = runner(lambda args: (-9, "half", ""))
    with pytest.raises(CommandError, match="could not be run: it was stopped by signal 9"):
        stopped.attempt("validate", "-json")


def test_a_timeout_is_reported():
    def slow(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, 120)

    tool = CommandRunner("terraform", "/usr/bin/terraform", runner=slow)
    for start in (tool.run, tool.attempt):
        with pytest.raises(CommandError, match="terraform plan timed out after 120s"):
            start("plan")


def test_a_missing_tool_gives_the_install_hint(monkeypatch):
    monkeypatch.setenv("PATH", "")
    tool = CommandRunner("terraform", install_hint="install it from developer.hashicorp.com")
    with pytest.raises(CommandError, match="'terraform' is not on PATH") as caught:
        tool.run("version")
    assert "hashicorp" in (caught.value.hint or "")


def test_subclasses_supply_their_own_error_type_and_hints():
    class ToolError(CommandError):
        pass

    class Tool(CommandRunner):
        error_type = ToolError

        def hint_for(self, detail: str) -> str | None:
            return "run 'tool login'" if "401" in detail else None

    tool = Tool("tool", "/bin/tool", runner=FakeRunner(lambda args: (1, "", "HTTP 401")))
    with pytest.raises(ToolError) as caught:
        tool.run("status")
    assert caught.value.hint == "run 'tool login'"


def test_an_exchange_passes_bytes_both_ways_and_never_logs_or_shows_them(caplog):
    given = []

    def tool(cmd, **options):
        given.append(options["input"])
        return subprocess.CompletedProcess(cmd, 0, b"  k\xc3\xa4y\r\n\x1b[0m\n", b"n\xffte")

    command = CommandRunner("vault", "/usr/bin/vault", runner=tool)
    with caplog.at_level("DEBUG"):
        done = command.exchange("store", stdin=b"s3cret")
        command.exchange("lookup")
    assert given == [b"s3cret", b""]  # never the terminal, which a tool could wait on
    assert (done.code, done.out, done.err) == (0, b"  k\xc3\xa4y\r\n\x1b[0m\n", "n\ufffdte")
    assert repr(done) == "Exchange(code=0)"
    assert "s3cret" not in caplog.text


def test_an_exchange_with_a_tool_that_is_stopped_or_cannot_start_is_an_error():
    def stopped(cmd, **options):
        return subprocess.CompletedProcess(cmd, -9, b"", b"")

    def missing(cmd, **options):
        raise PermissionError(13, "Permission denied")

    for tool, why in ((stopped, "stopped by signal 9"), (missing, "Permission denied")):
        with pytest.raises(CommandError, match=why):
            CommandRunner("vault", "/usr/bin/vault", runner=tool).exchange("lookup")


# Finding a program ---------------------------------------------------------------------


def install(folder, name="az", says="hello"):
    """A program called ``name`` in ``folder``, which prints ``says``."""
    folder.mkdir(exist_ok=True)
    path = folder / (f"{name}.cmd" if sys.platform == "win32" else name)
    echo = f"@echo {says}\n" if sys.platform == "win32" else f"#!/bin/sh\necho {says}\n"
    path.write_text(echo, encoding="utf-8")
    path.chmod(0o755)
    return path


def same(found, path):
    # Windows' own ending can be in capitals, and it takes both for one file.
    return found is not None and os.path.normcase(found) == os.path.normcase(str(path))


def test_a_program_left_in_the_current_folder_never_runs_in_place_of_the_one_on_path(
    tmp_path, monkeypatch
):
    installed = install(tmp_path / "bin", says="the real one")
    install(tmp_path / "repository", says="planted")
    monkeypatch.chdir(tmp_path / "repository")
    monkeypatch.setenv("PATH", str(tmp_path / "bin"))
    assert same(find_program("az"), installed)
    assert CommandRunner("az").run().strip() == "the real one"


@pytest.mark.parametrize("entry", ["", ".", "repository", os.path.join("..", "x")], ids=repr)
def test_only_the_folders_that_path_gives_in_full_are_looked_in(entry, tmp_path, monkeypatch):
    install(tmp_path / "x")
    install(tmp_path / "x" / "repository")
    monkeypatch.chdir(tmp_path / "x")
    monkeypatch.setenv("PATH", entry)
    assert find_program("az") is None
    installed = install(tmp_path / "bin")
    monkeypatch.setenv("PATH", os.pathsep.join([entry, str(tmp_path / "bin")]))
    assert same(find_program("az"), installed)
    monkeypatch.delenv("PATH")
    assert find_program("az") is None


def test_the_first_folder_on_path_with_the_program_wins(tmp_path, monkeypatch):
    (tmp_path / "empty").mkdir()
    (tmp_path / "folder" / "az").mkdir(parents=True)  # a folder is no program
    first = install(tmp_path / "first")
    install(tmp_path / "second")
    folders = ("missing", "empty", "folder", "first", "second")
    monkeypatch.setenv("PATH", os.pathsep.join(str(tmp_path / name) for name in folders))
    assert same(find_program("az"), first)
    assert find_program("terraform") is None


@pytest.mark.skipif(sys.platform == "win32", reason="there it is the ending that says so")
def test_a_file_that_may_not_be_run_is_no_program(tmp_path, monkeypatch):
    install(tmp_path / "first").chmod(0o644)
    second = install(tmp_path / "second")
    path = os.pathsep.join([str(tmp_path / "first"), str(tmp_path / "second")])
    monkeypatch.setenv("PATH", path)
    assert find_program("az") == str(second)
    assert program_at(tmp_path / "first" / "az") is None


def test_windows_finds_a_program_by_the_endings_it_knows(tmp_path, monkeypatch):
    monkeypatch.setattr("libre_devops_helpers.core.process.sys.platform", "win32")
    for name in ("bw", "bw.CMD", "op.EXE", "op.CMD", "notes.txt", "python3.11.EXE"):
        (tmp_path / name).write_text("", encoding="utf-8")
        (tmp_path / name).chmod(0o755)
    monkeypatch.setenv("PATH", f'"{tmp_path}"')  # quotes are allowed around one
    monkeypatch.setenv("PATHEXT", ".COM;.EXE;;.BAT;.CMD")
    for name, found in {
        "bw": "bw.CMD",  # not the script for a shell beside it
        "op": "op.EXE",
        "op.CMD": "op.CMD",
        "python3.11": "python3.11.EXE",
        "notes": None,
        "notes.txt": None,
    }.items():
        assert find_program(name) == (str(tmp_path / found) if found else None)
    monkeypatch.delenv("PATHEXT")
    assert find_program("op") == str(tmp_path / "op.EXE")


@pytest.mark.skipif(sys.platform != "win32", reason="only Windows has them")
def test_the_programs_windows_comes_with_are_found():
    system = os.path.join(os.environ["SYSTEMROOT"], "System32")
    assert same(find_program("cmd"), os.path.join(system, "cmd.exe"))
    powershell = os.path.join(system, "WindowsPowerShell", "v1.0", "powershell.exe")
    assert same(find_program("powershell"), powershell)
