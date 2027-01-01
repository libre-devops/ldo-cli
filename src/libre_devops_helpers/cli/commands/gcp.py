"""Google Cloud commands: who gcloud's sign-in is, and the projects it can see."""

from collections.abc import Iterable

import typer

from libre_devops_helpers.cli import render
from libre_devops_helpers.cli.options import (
    GcpProfileOption,
    GcpProjectOption,
    OutputOption,
    SortOption,
    UniqueOption,
    get_runtime,
)
from libre_devops_helpers.cli.render import Output
from libre_devops_helpers.gcp.resourcemanager import Project

gcp_app = typer.Typer(
    rich_markup_mode="markdown",
    help="Google Cloud: who gcloud is signed in as, and the projects that account can see. "
    "Signs in as gcloud does, with no key file, and keeps nothing itself.",
    no_args_is_help=True,
)


def register(app: typer.Typer) -> None:
    """Add the ``gcp`` commands to ``app``."""
    app.add_typer(gcp_app, name="gcp")


@gcp_app.command("whoami")
def whoami(
    ctx: typer.Context,
    profile: GcpProfileOption = None,
    project: GcpProjectOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Show the Google account that commands run as, and the project they read.

    It asks Google itself, with gcloud's own sign-in, so it also shows that the sign-in
    still works. Any account may ask who it is; the project's own details need
    resourcemanager.projects.get on it.

    In GitHub Actions the project's number, and the number of its organisation or folder,
    are hidden in the job's log.
    """
    runtime = get_runtime(ctx).gcp
    chosen = runtime.profile(profile, project)
    caller = runtime.identity(chosen).caller()
    found = runtime.resource_manager(chosen).project(chosen.project) if chosen.project else None
    data = {
        "profile": chosen.name,
        "account": caller.email or None,
        "kind": caller.kind or None,
        "subject": caller.subject or None,
        "project_id": found.id if found else None,
        "project_number": found.number if found else None,
        "project_name": found.name if found else None,
        "parent": (found.parent or None) if found else None,
        "state": found.state if found else None,
    }
    if found is None:
        render.note("no project is set: name one with --project, or 'gcloud config set project'")
    else:
        render.mask(_numbers([found]), get_runtime(ctx).environ, table=output is Output.TABLE)
    if output is not Output.TABLE:
        headers = ["PROFILE", "ACCOUNT", "KIND", "PROJECT", "NUMBER", "NAME", "PARENT", "STATE"]
        row = [chosen.name or "", caller.email, caller.kind, *_project_cells(found)]
        render.emit(output, headers, [row], data)
        return
    number, name, parent, state = _project_cells(found)[1:]
    render.echo(
        render.pairs(
            [
                ("Profile", chosen.label),
                ("Account", caller.email),
                ("Kind", caller.kind),
                ("Subject", caller.subject),
                ("Project", found.id if found else ""),
                ("Number", number),
                ("Name", name),
                ("Parent", parent),
                ("State", state),
            ]
        )
    )


@gcp_app.command("projects")
def projects(
    ctx: typer.Context,
    profile: GcpProfileOption = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """The projects the account can read, in any organisation or folder.

    A project waiting to be deleted is listed too, and its state says so. Needs
    resourcemanager.projects.get on each project it is to show.

    In GitHub Actions each project's number, and the number of its organisation or folder,
    are hidden in the job's log.
    """
    runtime = get_runtime(ctx).gcp
    found = runtime.resource_manager(runtime.profile(profile, None)).projects()
    render.mask(_numbers(found), get_runtime(ctx).environ, table=output is Output.TABLE)
    render.emit(
        output,
        ["PROJECT", "NUMBER", "NAME", "PARENT", "STATE", "LABELS"],
        [[*_project_cells(item), _labels(item)] for item in found],
        [
            {
                "project_id": item.id,
                "project_number": item.number,
                "name": item.name,
                "parent": item.parent or None,
                "state": item.state,
                "created": item.created.isoformat() if item.created else None,
                "labels": dict(item.labels),
            }
            for item in found
        ],
    )


def _project_cells(project: Project | None) -> list[str]:
    """A project's id, number, name, parent and state, or as many empty cells for none."""
    if project is None:
        return ["", "", "", "", ""]
    return [project.id, project.number, project.name, project.parent, project.state]


def _numbers(projects: Iterable[Project]) -> list[str]:
    """Each project's number, and the number of the organisation or folder it is in: what
    a public log should not show."""
    found = []
    for project in projects:
        found.append(project.number)
        found.append(project.parent.rpartition("/")[2])
    return found


def _labels(project: Project) -> str:
    """A project's labels on one line, in the order Google gives them."""
    return ", ".join(f"{key}={value}" for key, value in project.labels.items())
