"""Microsoft 365 Copilot and Security Copilot agents: check them, test their KQL, and list or
publish app packages in an organisation's catalog.

Each part adds its own commands to ``copilot_app``: validate.py (``validate``), kql.py
(``test``, which runs KQL cases in the Kusto emulator) and apps.py (``apps list``, ``show``
and ``publish``).
"""

import typer

from libre_devops_helpers.cli.commands.copilot import apps, kql, validate

copilot_app = typer.Typer(
    rich_markup_mode="markdown",
    help=(
        "Copilot agents: check Microsoft 365 Copilot app packages and Security Copilot "
        "manifests offline, test their KQL in the Kusto emulator, and list or publish apps "
        "in your organisation's catalog."
    ),
    no_args_is_help=True,
)
validate.register(copilot_app)
kql.register(copilot_app)
apps.register(copilot_app)


def register(app: typer.Typer) -> None:
    """Add the ``copilot`` commands to ``app``."""
    app.add_typer(copilot_app, name="copilot")
