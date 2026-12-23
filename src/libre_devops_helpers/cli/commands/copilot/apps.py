"""The organisation's app catalog: list its apps, show one, and publish an app package (a
Microsoft 365 Copilot agent is one) or a new version of one.

``list`` and ``show`` only read. ``publish`` checks the package offline first, as
``copilot validate`` does, reads the catalog, says what it would publish, and sends nothing
without ``--write``. An app in the catalog already, or a version it has already, is left
alone, so a second run publishes nothing. Publishing is for a signed-in user only: Graph
has no application permission for it.
"""

from pathlib import Path
from typing import Annotated, Any

import typer

from libre_devops_helpers.cli import render
from libre_devops_helpers.cli.changes import MaxChangesOption, WriteOption, report
from libre_devops_helpers.cli.options import (
    OutputOption,
    ProfileOption,
    SortOption,
    UniqueOption,
    get_runtime,
)
from libre_devops_helpers.cli.render import Output
from libre_devops_helpers.cli.runtime import MicrosoftRuntime
from libre_devops_helpers.core import brand
from libre_devops_helpers.core.errors import ConfigError, InputError
from libre_devops_helpers.microsoft.config import Profile
from libre_devops_helpers.microsoft.copilot import publishing, validation
from libre_devops_helpers.microsoft.copilot.catalog import AppDefinition, CatalogApp, CatalogClient
from libre_devops_helpers.microsoft.copilot.findings import Finding
from libre_devops_helpers.microsoft.copilot.publishing import Package, Plan
from libre_devops_helpers.microsoft.tokens import decode_token

apps_app = typer.Typer(
    rich_markup_mode="markdown",
    name="apps",
    help="The organisation's app catalog: list its apps, show one, and publish an app "
    "package or a new version of one.",
    no_args_is_help=True,
)
_HEADERS = ["APP", "VERSION", "STATE", "CHANGED", "ID", "MANIFEST ID"]
_VERSION_HEADERS = ["VERSION", "STATE", "CHANGED", "DESCRIPTION", "ID"]
_STATE_COLOURS = {"published": "green", "submitted": "yellow", "rejected": "red"}
# The sign-ins that are an application's own. Graph publishes for a signed-in user only.
_APP_AUTH = frozenset({"client-secret", "workload-identity", "managed-identity"})
_DELEGATED_HINT = (
    "Graph publishes an app only for a signed-in user, and has no application permission "
    'for it: use a profile with auth = "interactive", "device-code" or "azure-cli", signed '
    "in as a person"
)
# The most failures a refused package names; copilot validate shows them all.
_FAILS_NAMED = 3


def register(app: typer.Typer) -> None:
    """Add the ``apps`` commands to ``app`` (the ``copilot`` group)."""
    app.add_typer(apps_app)


@apps_app.command("list")
def list_apps(
    ctx: typer.Context,
    profile: ProfileOption = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """The organisation's own apps in the catalog: each one's latest version and its state
    (published, submitted for review, or rejected), and its two ids, the catalog's and the
    one in its manifest.

    An app just published can take a day or two to be listed. Needs AppCatalog.Read.All on
    the Graph token, or AppCatalog.Submit or AppCatalog.ReadWrite.All.
    """
    runtime = get_runtime(ctx).microsoft
    selected = runtime.profile(profile)
    found = runtime.copilot_catalog(selected).apps()
    render.emit(output, _HEADERS, [_row(app) for app in found], [_record(app) for app in found])
    render.note(f"{len(found)} app(s) in the catalog (profile {selected.name})")


@apps_app.command("show")
def show(
    ctx: typer.Context,
    app_id: Annotated[
        str,
        typer.Argument(
            metavar="APP_ID",
            help="The app's id, as apps list shows it, or the id in its manifest.",
        ),
    ],
    profile: ProfileOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """One app in the catalog: its ids, and each of its versions with its state."""
    runtime = get_runtime(ctx).microsoft
    found = runtime.copilot_catalog(runtime.profile(profile)).app(app_id)
    if output is not Output.TABLE:
        render.emit(output, _HEADERS, [_row(found)], _record(found))
        return
    render.echo(render.pairs(_pairs(found)))
    render.echo()
    render.echo(render.title("Versions"))
    rows = [_version_row(version) for version in reversed(found.definitions)]
    render.echo(render.table(_VERSION_HEADERS, rows))


@apps_app.command("publish")
def publish(
    ctx: typer.Context,
    package: Annotated[
        Path,
        typer.Argument(
            metavar="ZIP",
            help="The app package: a zip with manifest.json at its root.",
            exists=True,
            dir_okay=False,
        ),
    ],
    update: Annotated[
        str | None,
        typer.Option(
            "--update",
            metavar="APP_ID",
            help="Publish the package as a new version of this app, by its id as apps list "
            "shows it or the id in its manifest.",
            show_default=False,
        ),
    ] = None,
    review: Annotated[
        bool,
        typer.Option(
            "--review",
            help="Submit the package for an administrator to review, rather than publish "
            "it: all AppCatalog.Submit allows.",
        ),
    ] = False,
    max_changes: MaxChangesOption = publishing.MAX_CHANGES,
    write: WriteOption = False,
    profile: ProfileOption = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Publish an app package to the organisation's catalog, or with --update a new version
    of an app in it. --review submits it for an administrator to review instead.

    The package is checked offline first, as copilot validate checks it, and one that
    fails is refused with nothing sent. The catalog is read next: a package whose manifest
    id is there already is left alone (a new version goes with --update), and so is a
    version the app has already, so a second run publishes nothing. A version older than
    the app's latest, or one starting with 0, is refused. An app just published can take a
    day or two to be listed.

    Without --write this only says what it would publish, and exits 3. A package submitted
    for review waits for an administrator, and the run exits 3. Graph publishes only for a
    signed-in user, so a profile that signs in as an application is refused. Publishing
    needs AppCatalog.ReadWrite.All on the Graph token (AppCatalog.Submit is enough for
    --review), and a new version also needs the Teams Service Administrator role or higher.
    """
    runtime = get_runtime(ctx).microsoft
    selected = runtime.profile(profile)
    _refuse_an_application(selected)
    read = publishing.read_package(package)
    _refuse_failures(read)
    _refuse_an_application_token(runtime, selected)
    client = runtime.copilot_catalog(selected)
    planned = _plan(client, read, update, review)
    outcomes, stopped = publishing.carry_out(client, [planned], write=write, limit=max_changes)
    report(
        output,
        outcomes,
        what="app",
        columns=("app", "package"),
        named=_named,
        limit=max_changes,
        write=write,
        stopped=stopped,
        waiting=publishing.SUBMITTED_FOR_REVIEW,
    )


def _refuse_an_application(profile: Profile) -> None:
    """A ConfigError for a profile whose sign-in is an application's, by its settings."""
    if profile.auth in _APP_AUTH:
        raise ConfigError(
            f"profile {profile.name!r} signs in as an application (auth = {profile.auth!r})",
            hint=_DELEGATED_HINT,
        )


def _refuse_an_application_token(microsoft: MicrosoftRuntime, profile: Profile) -> None:
    """A ConfigError for a profile whose Graph token is an application's: an Azure CLI
    signed in as a service principal, say."""
    token = microsoft.tokens(profile).get_token(profile.cloud.graph_url, profile.tenant_id)
    if decode_token(token.token).identity_type == "app":
        raise ConfigError(
            f"profile {profile.name!r} signs in as an application", hint=_DELEGATED_HINT
        )


def _refuse_failures(package: Package) -> None:
    """An InputError naming the first few things the offline check fails ``package`` on:
    the bytes that would be sent, whatever has become of the file since."""
    path = package.path
    found = validation.validate_zip(path, package.content)
    failures = [finding for finding in found if finding.failed]
    if not failures:
        return
    named = "; ".join(_failure(finding) for finding in failures[:_FAILS_NAMED])
    more = len(failures) - _FAILS_NAMED
    raise InputError(
        f"{path} fails {len(failures)} check(s): {named}"
        + (f"; and {more} more" if more > 0 else ""),
        hint=f"see them all with {brand.command(f'copilot validate {path}')}",
    )


def _failure(finding: Finding) -> str:
    """One failure, where it is and what it says."""
    where = f"{finding.file} {finding.path}" if finding.path else finding.file
    return f"{where}: {finding.message}"


def _plan(client: CatalogClient, package: Package, update: str | None, review: bool) -> Plan:
    """What publishing ``package`` would change, from the catalog as it stands: a new app,
    or with ``update`` a new version of that one."""
    if update is None:
        found = client.by_external_id(package.app_id)
        return publishing.plan_new(package, found, review=review)
    return publishing.plan_update(package, client.app(update), review=review)


def _named(planned: Plan) -> tuple[str, str]:
    """The two things that say which package a plan is for: the app's name, and the file."""
    return planned.package.name, planned.package.path.name


def _row(app: CatalogApp) -> list[render.Cell]:
    latest = app.latest
    return [
        app.name,
        latest.version if latest else "-",
        _state(latest.state if latest else ""),
        render.when(latest.changed if latest else None),
        app.id,
        app.external_id,
    ]


def _version_row(version: AppDefinition) -> list[render.Cell]:
    return [
        version.version,
        _state(version.state),
        render.when(version.changed),
        version.short_description,
        version.id,
    ]


def _state(state: str) -> render.Cell:
    return (state or "-", _STATE_COLOURS.get(state.casefold()))


def _pairs(app: CatalogApp) -> list[tuple[str, str]]:
    latest = app.latest
    return [
        ("App", app.name),
        ("ID", app.id),
        ("Manifest ID", app.external_id),
        ("Distribution", app.distribution_method),
        ("Version", latest.version if latest else ""),
        ("State", latest.state if latest else ""),
        ("Changed", render.when(latest.changed) if latest else ""),
    ]


def _record(app: CatalogApp) -> dict[str, Any]:
    """An app as -o json gives it: its ids, its latest version and every version."""
    latest = app.latest
    return {
        "name": app.name,
        "id": app.id,
        "manifest_id": app.external_id,
        "distribution_method": app.distribution_method.casefold() or None,
        "version": latest.version if latest else None,
        "state": latest.state if latest else None,
        "versions": [_version_record(version) for version in app.definitions],
    }


def _version_record(version: AppDefinition) -> dict[str, Any]:
    return {
        "id": version.id,
        "version": version.version,
        "state": version.state or None,
        "short_description": version.short_description or None,
        "changed": version.changed.isoformat() if version.changed else None,
    }
