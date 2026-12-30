"""The ldo root command.

Commands parse arguments and render results; the work happens in the importable
subpackages. Library errors are turned into a message and an exit code here,
and only here.
"""

import contextlib
import errno
import io
import os
import shlex
import sys
from pathlib import Path
from typing import Annotated

import typer

from libre_devops_helpers import __version__
from libre_devops_helpers.cli import render
from libre_devops_helpers.cli.commands import (
    automation,
    aws,
    az,
    azure,
    config,
    confluence,
    copilot,
    devices,
    entra,
    gcp,
    graph,
    incidents,
    intune,
    jira,
    json_files,
    keyvault,
    logicapp,
    logs,
    network,
    news,
    pim,
    pim_changes,
    planner,
    profiles,
    secret,
    selftest,
    snow,
    terraform,
    token,
    welcome,
    xdr,
    yaml_files,
)
from libre_devops_helpers.cli.exits import ERROR
from libre_devops_helpers.cli.runtime import Runtime
from libre_devops_helpers.core import brand
from libre_devops_helpers.core import colour as core_colour
from libre_devops_helpers.core.errors import LdoError
from libre_devops_helpers.core.log import LOG_FORMATS, configure_logging, normalise_format

app = typer.Typer(
    rich_markup_mode="markdown",
    name=brand.COMMAND,
    help=f"{brand.DISPLAY_NAME}: fast helpers for Entra ID, Defender XDR, Intune, "
    "Azure, Graph, PIM, Logic Apps, ServiceNow, Jira and Confluence, and for Terraform modules. "
    "Signs in as you, and reads unless a command is given --write. "
    f"Docs: {brand.docs('README')}",
    pretty_exceptions_enable=False,
    context_settings={"help_option_names": ["-h", "--help"]},
)


def _show_version(value: bool) -> None:
    if value:
        typer.echo(f"{brand.COMMAND} {__version__}")
        raise typer.Exit()


@app.callback(invoke_without_command=True)
def _root(
    ctx: typer.Context,
    config_path: Annotated[
        Path | None,
        typer.Option(
            "--config",
            help=f"Config file. Default: ${brand.CONFIG_ENV}, "
            f"else ~/.config/{brand.CONFIG_DIR}/config.toml.",
            dir_okay=False,
            show_default=False,
        ),
    ] = None,
    verbose: Annotated[
        int, typer.Option("--verbose", "-v", count=True, help="-v info, -vv debug (stderr).")
    ] = 0,
    log_format: Annotated[
        str,
        typer.Option(
            "--log-format",
            envvar=brand.LOG_FORMAT_ENV,
            help=f"Log line format on stderr: {', '.join(LOG_FORMATS)} (OTLP/JSON).",
        ),
    ] = "text",
    log_level: Annotated[
        str | None,
        typer.Option(
            "--log-level",
            envvar=brand.LOG_LEVEL_ENV,
            help="Minimum log level (trace, debug, info, warn, error, fatal). -v and -vv win.",
            show_default=False,
        ),
    ] = None,
    colour: Annotated[
        bool | None,
        typer.Option(
            "--colour/--no-colour",
            "--color/--no-color",
            help="Colour the output, or not. Default: on a terminal, unless NO_COLOR is set; "
            "FORCE_COLOR turns it on.",
            show_default=False,
        ),
    ] = None,
    version: Annotated[
        bool,
        typer.Option(
            "--version", callback=_show_version, is_eager=True, help="Show the version and exit."
        ),
    ] = False,
) -> None:
    configure_logging(verbose, log_format, log_level)
    # One colour decision for everything written: click keeps or strips the styles by it.
    core_colour.use(colour)
    ctx.color = core_colour.setting()
    render.sort_rows(None)
    render.unique_rows(None)
    render.structured_output(normalise_format(log_format) != "text")
    # Tests pass a prepared Runtime as obj; a real run builds one here.
    if not isinstance(ctx.obj, Runtime):
        ctx.obj = Runtime(config_path=config_path)
    elif config_path is not None:
        ctx.obj.config_path = config_path
    ctx.obj.configure_network()
    ctx.call_on_close(ctx.obj.close)
    render.begin_report()
    ctx.call_on_close(render.finish_report)
    if ctx.invoked_subcommand is None:
        # Bare 'ldo': a greeting, then the help.
        render.banner()
        typer.echo(ctx.get_help())
        raise typer.Exit()


for _module in (
    welcome,
    config,
    profiles,
    secret,
    az,
    entra,
    graph,
    xdr,
    copilot,
    intune,
    azure,
    keyvault,
    logs,
    logicapp,
    pim,
    devices,
    aws,
    gcp,
    snow,
    jira,
    confluence,
    news,
    planner,
    terraform,
    json_files,
    yaml_files,
    network,
    selftest,
):
    _module.register(app)
# Token commands are about Entra-issued tokens, so they live in the entra group.
token.register(entra.entra_app)
# Incidents are Defender XDR's (Sentinel's included), so they live in the xdr group.
incidents.register(xdr.xdr_app)
# Automation accounts are Azure resources, so they live in the azure group.
automation.register(azure.azure_app)
# Activating and deactivating a role are PIM commands, in a module of their own that
# uses what the reading ones share.
pim_changes.register(pim.pim_app)


def command_name(arguments: list[str]) -> str:
    """The command ``arguments`` run, as ``xdr analyzer``: the leading words that name one,
    past the root's options."""
    command = typer.main.get_command(app)
    words: list[str] = []
    for word in arguments:
        if word.startswith("-") and not words:
            continue
        found = getattr(command, "commands", {}).get(word)
        if found is None:
            break
        command, words = found, [*words, word]
    return " ".join(words)


class _Nowhere(io.TextIOWrapper):
    """The stdout of a run that was given none. Windows calls its null device a terminal, for
    which ``-o html`` would write its page to a file here and open it."""

    def isatty(self) -> bool:
        return False


def _ready_stdout() -> None:
    """Have a stdout that takes whatever a command writes, where Python would stop with a
    traceback."""
    if sys.stdout is None:  # it was closed (>&-), so what is written goes nowhere
        null = open(os.devnull, "wb")  # noqa: SIM115 - for the whole run
        sys.stdout = _Nowhere(null, encoding="utf-8", errors="surrogateescape")
    elif isinstance(sys.stdout, io.TextIOWrapper) and sys.stdout.errors == "strict":
        # A file name need not be UTF-8 text: the bytes that are not are written as they were.
        sys.stdout.reconfigure(errors="surrogateescape")


def main() -> None:
    """Console entry point: run the app and report library errors cleanly."""
    _ready_stdout()
    # The command line as typed, for a page -o html writes (tokens never go on it).
    arguments = sys.argv[1:]
    render.begin_report(
        command=shlex.join([brand.COMMAND, *arguments]), heading=command_name(arguments)
    )
    try:
        app()
    except LdoError as exc:
        render.error(str(exc), exc.hint)
        sys.exit(exc.exit_code)
    except OSError as exc:
        if exc.errno != errno.ENOSPC:
            raise
        render.error(f"cannot write the output: {exc.strerror}")
        with contextlib.suppress(OSError):  # else Python writes the rest of it again at the end
            sys.stdout.close()
        sys.exit(ERROR)
