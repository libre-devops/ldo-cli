import errno
import io
import json
import os
import re
import runpy
import sys

import pytest

from fakes.tenant import invoke, runner
from fakes.tfpolicy import policy, write_policies
from libre_devops_helpers import cli
from libre_devops_helpers.cli import app
from libre_devops_helpers.core import brand


def test_otlp_log_lines_go_to_stderr(config_file, tenant):
    result = invoke(
        config_file, tenant, ["-vv", "--log-format", "otlp", "xdr", "machines", "web01"]
    )
    assert result.exit_code == 0, result.output
    lines = [line for line in result.stderr.splitlines() if line.startswith("{")]
    assert lines
    record = json.loads(lines[0])["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]
    assert record["severityText"] == "DEBUG"
    assert "eyJ" not in result.stderr


def test_ldo_log_level_from_the_environment_turns_on_logging(config_file, tenant, monkeypatch):
    monkeypatch.setenv("LDO_LOG_LEVEL", "DEBUG")
    monkeypatch.setenv("LDO_LOG_FORMAT", "OtlpIndented")
    result = invoke(config_file, tenant, ["xdr", "machines", "web01"])
    assert result.exit_code == 0, result.output
    lines = [line for line in result.stderr.splitlines() if line.startswith('{"resourceLogs"')]
    assert lines


def test_version():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.stdout.startswith("ldo ")


def test_the_package_runs_as_a_module(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["python -m", "--version"])
    with pytest.raises(SystemExit) as caught:
        runpy.run_module(cli.__name__.rsplit(".", 1)[0], run_name="__main__")
    assert caught.value.code == 0
    assert capsys.readouterr().out.startswith(f"{brand.COMMAND} ")


def test_main_prints_library_errors_with_hint_and_exit_code(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr("sys.argv", ["ldo", "--config", str(tmp_path / "x.toml"), "profiles"])
    with pytest.raises(SystemExit) as caught:
        cli.main()
    assert caught.value.code == 1
    err = capsys.readouterr().err
    assert "error: config file not found" in err
    assert "hint: create one with 'ldo config init'" in err


@pytest.mark.skipif(sys.platform != "linux", reason="names are text on the other systems")
@pytest.mark.parametrize("shape", ["table", "csv", "tsv", "html"])
def test_a_file_name_that_is_not_utf8_is_written_as_it_is(monkeypatch, tmp_path, shape):
    folder = tmp_path / os.fsdecode(b"caf\xe9")
    write_policies(folder, {"a.policy.hcl": policy("Wrong")})
    argv = ["ldo", "terraform", "policy", "lint", str(folder), "-o", shape]
    monkeypatch.setattr("sys.argv", argv)
    written = io.BytesIO()
    monkeypatch.setattr("sys.stdout", io.TextIOWrapper(written, encoding="utf-8"))
    with pytest.raises(SystemExit) as caught:
        cli.main()
    assert caught.value.code == 3
    assert b"caf\xe9/a.policy.hcl:1" in written.getvalue()


class Refusing(io.RawIOBase):
    """A file that takes nothing, for the reason given."""

    def __init__(self, reason):
        self.reason = reason

    def writable(self):
        return True

    def write(self, data):
        raise OSError(self.reason, os.strerror(self.reason))


def lint_wrong(monkeypatch, tmp_path, stdout, *options):
    """Run lint where it finds something, writing to ``stdout``, and return how it ended."""
    write_policies(tmp_path, {"a.policy.hcl": policy("Wrong")})
    argv = ["ldo", "terraform", "policy", "lint", str(tmp_path), *options]
    monkeypatch.setattr("sys.argv", argv)
    monkeypatch.setattr("sys.stdout", stdout)
    with pytest.raises(BaseException) as caught:  # noqa: PT011 - the caller says which
        cli.main()
    return caught.value


@pytest.mark.parametrize("shape", ["table", "json", "csv", "tsv"])
def test_a_full_disk_is_an_error_whatever_was_found(monkeypatch, tmp_path, capsys, shape):
    stdout = io.TextIOWrapper(io.BufferedWriter(Refusing(errno.ENOSPC)), encoding="utf-8")
    ended = lint_wrong(monkeypatch, tmp_path, stdout, "-o", shape)
    assert isinstance(ended, SystemExit)
    assert ended.code == 1
    err = capsys.readouterr().err
    assert err.endswith("error: cannot write the output: No space left on device\n")
    assert stdout.closed  # so that Python does not try again as it ends


def test_a_fault_of_the_system_that_is_no_full_disk_is_not_called_one(monkeypatch, tmp_path):
    stdout = io.TextIOWrapper(Refusing(errno.EIO), encoding="utf-8", write_through=True)
    ended = lint_wrong(monkeypatch, tmp_path, stdout)
    assert isinstance(ended, OSError)
    assert ended.errno == errno.EIO


@pytest.mark.parametrize("shape", ["table", "json", "html"])
def test_with_stdout_closed_the_exit_code_still_says_what_was_found(monkeypatch, tmp_path, shape):
    monkeypatch.chdir(tmp_path)
    ended = lint_wrong(monkeypatch, tmp_path, None, "-o", shape)
    assert isinstance(ended, SystemExit)
    assert ended.code == 3
    assert not list(tmp_path.glob("*.html"))  # a page is written here only for a terminal
    sys.stdout.write("caf\udce9")  # a file name that is not UTF-8
    sys.stdout.close()


def commands():
    """Every command and group, with its path, e.g. (["entra", "devices"], command)."""
    import typer

    found = []

    def walk(command, path):
        found.append((path, command))
        for name, sub in (getattr(command, "commands", None) or {}).items():
            walk(sub, [*path, name])

    walk(typer.main.get_command(app), [])
    return found


def test_help_text_survives_markdown_rendering():
    # Help is rendered as markdown (so paragraphs reflow), which drops <tags> and turns
    # *stars* into emphasis: keep both out of help text.
    for path, command in commands():
        texts = [command.help or "", *[getattr(p, "help", None) or "" for p in command.params]]
        for text in texts:
            assert "<" not in text, path
            assert not re.search(r"(^|\s)\*\S", text), path


def test_every_command_has_help_that_renders():
    found = commands()
    assert len(found) > 80
    for path, _ in found:
        result = runner.invoke(app, [*path, "--help"])
        assert result.exit_code == 0, (path, result.output)


def test_in_otlp_mode_stderr_is_nothing_but_otlp_json_lines(config_file, tenant):
    args = ["--log-format", "otlp", "--log-level", "info", "xdr", "machines", "web01,ghost"]
    result = invoke(config_file, tenant, args)
    assert result.exit_code == 3, result.output
    lines = result.stderr.splitlines()
    assert lines
    bodies = []
    for line in lines:
        record = json.loads(line)["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]
        bodies.append(record["body"]["stringValue"])
    assert any("1 of 2 found in Defender" in body for body in bodies)  # the note, as a record


def test_an_error_in_otlp_mode_is_an_error_record_with_its_hint(monkeypatch, capsys, tmp_path):
    argv = ["ldo", "--log-format", "otlp", "--config", str(tmp_path / "x.toml"), "profiles"]
    monkeypatch.setattr("sys.argv", argv)
    with pytest.raises(SystemExit):
        cli.main()
    (line,) = capsys.readouterr().err.splitlines()
    record = json.loads(line)["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]
    assert record["severityText"] == "ERROR"
    assert record["body"]["stringValue"].startswith("config file not found")
    attributes = {item["key"]: item["value"]["stringValue"] for item in record["attributes"][2:]}
    assert attributes["hint"] == "create one with 'ldo config init'"


@pytest.mark.parametrize("flag", ["--colour", "--color"])
def test_colour_can_be_asked_for_even_when_piped(flag, tmp_path):
    config = ["--config", str(tmp_path / "none.toml")]
    plain = runner.invoke(app, [*config, "welcome"])
    coloured = runner.invoke(app, [flag, *config, "welcome"])
    assert "\x1b[" not in plain.stdout
    assert "\x1b[" in coloured.stdout
    assert "\x1b[" not in runner.invoke(app, ["--no-color", *config, "welcome"]).stdout
    assert "\x1b[" in runner.invoke(app, [flag, "json", "show"], input="{}").stdout


def test_a_sort_is_for_the_command_it_was_given_to(tmp_path):
    from libre_devops_helpers.cli import render

    config = ["--config", str(tmp_path / "none.toml")]
    render.sort_rows(["name:desc"])
    render.unique_rows(["name"])
    runner.invoke(app, [*config, "config", "path"])
    assert render._Mode.order == ()
    assert render._Mode.distinct == ()


def test_a_command_is_named_by_the_words_that_choose_it():
    from libre_devops_helpers.cli.app import command_name

    assert command_name(["xdr", "analyzer", "result.zip", "-o", "html"]) == "xdr analyzer"
    assert command_name(["--verbose", "xdr", "incidents", "top", "--today"]) == "xdr incidents top"
    assert command_name(["results.zip"]) == ""
    assert command_name([]) == ""
