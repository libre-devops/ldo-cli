"""Commands that print a secret. Each is run for real, on every system: this Python."""

import os
import signal
import subprocess
import sys
import textwrap
import time

import pytest

from fakes.commands import own_config, printing, python
from fakes.shared_cases import cases, ids
from libre_devops_helpers.core import network, secret_command
from libre_devops_helpers.core.errors import AuthError, ConfigError
from libre_devops_helpers.core.secret_command import (
    SIZE_LIMIT,
    SecretCommand,
    batch_command_line,
    command_line,
    secret_in,
)

SHARED = cases("secret-command")
PRINTED = [case for case in SHARED if case["kind"] == "printed"]
BATCH = [case for case in SHARED if case["kind"] == "batch"]
ON_WINDOWS = sys.platform == "win32"


def command(*words, config=None):
    return SecretCommand("password_command", words, config)


def refused(asked, kind=AuthError):
    """The error of a command that gives no secret, in all the words a person sees."""
    with pytest.raises(kind) as raised:
        asked.read()
    return f"{raised.value} {raised.value.hint}"


# What it prints ------------------------------------------------------------------------


@pytest.mark.parametrize("case", PRINTED, ids=ids(PRINTED))
def test_all_that_is_printed_but_the_line_ending_is_the_secret(case):
    printed = bytes.fromhex(case["printed"])
    if case["secret"] is not None:
        assert secret_in(printed) == case["secret"]
        return
    with pytest.raises(ValueError, match=f"^{case['why']}$"):
        secret_in(printed)


@pytest.mark.parametrize("secret", ["p4ss word", "  p£ss 密 ", "\"x\" 'y' `z` $HOME %PATH% \\"])
def test_the_secret_comes_back_as_it_was_printed(secret):
    # The word is one that Python turns into the secret, so this is not a test of the arguments.
    code = f"import sys; sys.stdout.buffer.write(bytes.fromhex('{secret.encode().hex()}') + b'\\n')"
    assert command(*python(code)).read() == secret


@pytest.mark.parametrize(
    "words",
    [
        ("plain", "with space", ""),
        ('a "quoted" word', "it's", "back\\slash\\", 'both\\"'),
        ("$HOME", "%PATH%", "a&b|c<d>e^f(g)!h", "*", "~", "`ls`", "$(ls)", ";ls", "a\nb"),
        ("p£ss 密", "--option=x y"),
    ],
    ids=["spaces", "quotes", "shell", "unicode"],
)
def test_the_program_gets_each_word_as_it_is_with_no_shell_to_read_them(words):
    show = python("import sys; print(ascii(sys.argv[1:]))", *words)
    assert command(*show).read() == ascii(list(words))


def test_what_is_not_a_secret_is_refused_and_never_repeated():
    said = refused(command(*python("print('s3cret'); print('user: ana')")))
    assert "is not taken for a secret: it is more than one line" in said
    assert "password_command must print the secret and nothing else, on one line" in said
    assert "s3cret" not in said
    assert "ana" not in said


def test_a_command_that_fails_gives_no_secret_whatever_it_printed(capfd):
    code = "import sys; print('s3cret'); print('the vault is locked', file=sys.stderr); sys.exit(3)"
    said = refused(command(*python(code)))
    assert "ended with exit code 3, so password_command gave no secret" in said
    assert "s3cret" not in said
    assert code not in said  # nor its arguments, which can say where a secret is
    # What it says of itself is for the person, as it says it.
    assert capfd.readouterr().err.strip() == "the vault is locked"


@pytest.mark.skipif(ON_WINDOWS, reason="Windows has no signals to stop a program by")
def test_a_command_that_is_stopped_gives_no_secret():
    code = "import os, signal; print('s3cret', flush=True); os.kill(os.getpid(), signal.SIGTERM)"
    assert "was stopped by signal 15" in refused(command(*python(code)))


def test_more_than_a_secret_can_be_is_refused():
    code = "import sys; sys.stdout.write('x' * int(sys.argv[1]))"
    assert command(*python(code, str(SIZE_LIMIT))).read() == "x" * SIZE_LIMIT
    assert "it is too long" in refused(command(*python(code, str(SIZE_LIMIT + 1))))


def test_a_command_that_never_stops_printing_is_stopped():
    started = time.monotonic()
    assert "it is too long" in refused(command(*python("while True: print('x' * 1000)")))
    assert time.monotonic() - started < 30


# How it is run -------------------------------------------------------------------------


def test_it_has_a_time_limit_and_is_stopped_at_the_end_of_it(monkeypatch, caplog, tmp_path):
    monkeypatch.setattr(secret_command, "TIME_LIMIT", 1.5)
    monkeypatch.setattr(secret_command, "TELL_AFTER", 0.2)
    monkeypatch.setattr(secret_command, "_A_MOMENT", 0.2)
    still_there = tmp_path / "still-there"
    code = f"import time; time.sleep(4); open({str(still_there)!r}, 'w').close()"
    started = time.monotonic()
    said = refused(command(*python(code)))
    assert "did not end in 1.5 seconds, so password_command gave no secret" in said
    assert time.monotonic() - started < 4
    (told,) = [record.getMessage() for record in caplog.records]  # once
    assert told.startswith("waiting for ")
    assert told.endswith(", which password_command runs")
    time.sleep(max(0.0, 4.5 - (time.monotonic() - started)))
    assert not still_there.exists()


def test_something_it_leaves_running_is_not_waited_for(monkeypatch):
    # As a password manager may start its own service, which holds the output open.
    monkeypatch.setattr(secret_command, "_A_MOMENT", 0.3)
    code = """
        import subprocess, sys
        subprocess.Popen([sys.executable, "-c", "import time; time.sleep(6)"])
        print("s3cret")
    """
    started = time.monotonic()
    assert command(*python(textwrap.dedent(code))).read() == "s3cret"
    assert time.monotonic() - started < 5


def test_what_is_piped_in_to_this_tool_is_not_the_commands_to_read():
    # Such as a list of devices: this process's own standard input is no terminal here.
    asks = python("import sys; print(repr(sys.stdin.read()))")
    code = f"""
        from libre_devops_helpers.core.secret_command import SecretCommand
        print(SecretCommand("token_command", {asks!r}).read())
        print(input())
    """
    run = subprocess.run(
        [sys.executable, "-c", textwrap.dedent(code)],
        input="web01\n",
        capture_output=True,
        text=True,
    )
    assert run.stdout.splitlines() == ["''", "web01"], run.stderr


@pytest.mark.skipif(ON_WINDOWS, reason="needs a pseudo-terminal")
def test_it_can_ask_a_person_on_the_terminal():
    import pty

    asks = python("import sys; sys.stderr.write('PIN: '); sys.stderr.flush(); print(input())")
    code = f"""
        from libre_devops_helpers.core.secret_command import SecretCommand
        print(SecretCommand("token_command", {asks!r}).read())
    """
    person, terminal = pty.openpty()
    try:
        run = subprocess.Popen(
            [sys.executable, "-c", textwrap.dedent(code)],
            stdin=terminal,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        os.write(person, b"1234\n")
        out, said = run.communicate(timeout=30)
    finally:
        os.close(person)
        os.close(terminal)
    assert (out, said) == (b"1234\n", b"PIN: ")


@pytest.mark.skipif(ON_WINDOWS, reason="needs a process group to send Ctrl+C to")
def test_ctrl_c_ends_it_even_when_it_will_not_stop_by_itself(tmp_path):
    started = tmp_path / "started"
    stubborn = python(
        "import os, signal, sys, time; signal.signal(signal.SIGINT, signal.SIG_IGN); "
        "open(sys.argv[1], 'w').write(str(os.getpid())); time.sleep(30)",
        str(started),
    )
    code = f"""
        import signal
        from libre_devops_helpers.core.secret_command import SecretCommand
        # Ctrl+C is left alone in what a script runs in the background, as these tests may be.
        signal.signal(signal.SIGINT, signal.default_int_handler)
        SecretCommand("token_command", {stubborn!r}).read()
    """
    run = subprocess.Popen(
        [sys.executable, "-c", textwrap.dedent(code)],
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    until = time.monotonic() + 20
    while not (started.exists() and started.read_text(encoding="utf-8")):
        assert time.monotonic() < until
        time.sleep(0.02)
    os.killpg(run.pid, signal.SIGINT)
    _, said = run.communicate(timeout=20)
    assert said.rstrip().endswith(b"KeyboardInterrupt")
    with pytest.raises(ProcessLookupError):  # and it is gone too
        os.kill(int(started.read_text(encoding="utf-8")), 0)


def test_its_environment_is_this_tools_own_with_the_config_files_proxy(monkeypatch):
    monkeypatch.setenv("OP_ACCOUNT", "work")
    network.configure(network.NetworkSettings(proxy="http://proxy.example:3128"))
    names = ["OP_ACCOUNT", "HTTPS_PROXY", "LDO_SECRET_COMMAND"]
    show = python(f"import os; print([os.environ[name] for name in {names}])")
    assert command(*show).read() == "['work', 'http://proxy.example:3128', '1']"


def test_a_command_that_needs_another_is_not_run_or_it_could_go_round_for_ever(monkeypatch):
    monkeypatch.setenv("LDO_SECRET_COMMAND", "1")
    said = refused(command(*printing("s3cret")))
    assert "already inside a command like it" in said
    assert "in the keychain" in said


def test_only_the_programs_name_is_logged(caplog):
    with caplog.at_level("DEBUG"):
        assert command(*printing("s3cret"), "op://Work/ServiceNow").read() == "s3cret"
    assert "for password_command" in caplog.text
    for hidden in ("s3cret", "op://", "sys.stdout"):
        assert hidden not in caplog.text


# Which program it is -------------------------------------------------------------------


def test_only_your_own_config_file_can_name_a_command(monkeypatch, tmp_path):
    config = own_config(monkeypatch, tmp_path, "")
    assert command(*printing("s3cret"), config=config).read() == "s3cret"
    other = tmp_path / "config.toml"
    other.write_text("", encoding="utf-8")
    ran = tmp_path / "ran"
    asked = command(*python(f"open({str(ran)!r}, 'w').close()"), config=other)
    assert "only run from your own config file" in refused(asked, ConfigError)
    assert not ran.exists()


def test_a_program_in_the_current_folder_is_not_run(monkeypatch, tmp_path):
    planted = tmp_path / ("op.cmd" if ON_WINDOWS else "op")
    planted.write_text("@echo s3cret\n" if ON_WINDOWS else "#!/bin/sh\necho s3cret\n", "utf-8")
    planted.chmod(0o755)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", os.pathsep.join(["", ".", str(tmp_path / "bin")]))
    assert "was not found" in refused(command("op"), ConfigError)
    for path in (os.path.join(".", planted.name), os.path.join("..", tmp_path.name, "op")):
        said = refused(command(path), ConfigError)
        assert "must start with a program's name, or its full path" in said
    assert command(str(planted)).read() == "s3cret"  # you said which


@pytest.mark.parametrize("first", ["hunter2", "~/bin/op", "$HOME/bin/op", "/opt/hunter2"])
def test_the_first_word_is_not_repeated_since_it_may_be_the_secret(first):
    assert first not in refused(command(first, "read"), ConfigError)


@pytest.mark.skipif(ON_WINDOWS, reason="Windows says so when it looks for the program")
def test_a_file_that_is_no_program_says_what_the_system_says(tmp_path):
    broken = tmp_path / "op"
    broken.write_bytes(b"\x7fELF broken")
    broken.chmod(0o755)
    said = refused(command(str(broken)))
    assert "op could not be run for password_command: Exec format error" in said


# Batch files, which Windows gives to cmd.exe ---------------------------------------------


@pytest.mark.parametrize("case", BATCH, ids=ids(BATCH))
def test_a_batch_file_gets_only_words_that_cmd_leaves_alone(case):
    if case["line"] is not None:
        assert batch_command_line(case["program"], case["words"]) == case["line"]
        return
    with pytest.raises(ValueError, match=r'which can change " % ! \^ and line breaks') as raised:
        batch_command_line(case["program"], case["words"])
    assert str(raised.value).startswith("Windows runs az.cmd through cmd.exe")


@pytest.mark.skipif(not ON_WINDOWS, reason="only Windows has them")
@pytest.mark.parametrize("folder", ["bin", "my & bin (x)"])
def test_a_batch_file_gets_its_words_as_they_are(tmp_path, folder):
    place = tmp_path / folder
    place.mkdir()
    batch = place / "show.cmd"
    code = "import sys; print(ascii(sys.argv[1:]))"
    batch.write_text(f'@"{sys.executable}" -c "{code}" %*\n', encoding="utf-8")
    words = ["plain", "with space", "", "a&b|c<d>e(f)", "$HOME `x` 'y'", "C:\\dir\\", "p£ss"]
    assert command(str(batch), *words).read() == ascii(words)
    said = refused(command(str(batch), "%PATH%"), ConfigError)
    assert "password_command cannot be run: Windows runs show.cmd through cmd.exe" in said


@pytest.mark.skipif(not ON_WINDOWS, reason="only Windows has them")
def test_a_batch_file_is_run_by_the_systems_own_cmd_without_what_a_person_has_it_run_first():
    line = command_line(r"C:\Tools\az.CMD", ["a b"])
    cmd = os.path.join(os.environ["SYSTEMROOT"], "System32", "cmd.exe")
    assert line == rf'"{cmd}" /d /s /c ""C:\Tools\az.CMD" "a b""'
    assert os.path.isfile(cmd)


@pytest.mark.skipif(not ON_WINDOWS, reason="only Windows has them")
@pytest.mark.parametrize("ending", ["exit /b 3", "cmd /d /c exit 3"])
def test_a_batch_file_that_fails_gives_no_secret(tmp_path, ending):
    batch = tmp_path / "show.cmd"
    batch.write_text(f"@echo s3cret\n@{ending}\n", encoding="utf-8")
    assert "show.cmd ended with exit code 3, so password_command gave no" in refused(
        command(str(batch))
    )


@pytest.mark.skipif(not ON_WINDOWS, reason="only Windows looks in the current folder")
def test_a_batch_file_does_not_find_a_program_left_in_the_current_folder(tmp_path, monkeypatch):
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "show.cmd").write_text("@helper\n", encoding="utf-8")
    (tmp_path / "bin" / "helper.cmd").write_text("@echo the real one\n", encoding="utf-8")
    (tmp_path / "repository").mkdir()
    (tmp_path / "repository" / "helper.cmd").write_text("@echo planted\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path / "repository")
    monkeypatch.setenv("PATH", f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}")
    assert command("show").read() == "the real one"
