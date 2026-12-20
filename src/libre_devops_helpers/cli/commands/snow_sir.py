"""``snow sir``: security incidents (Security Incident Response). Their fields and choices
as the instance defines them, the incidents themselves, and raising one.

``raise`` changes nothing without ``--write``. An open security incident with the same
short description already is left alone, so running it twice raises one.
"""

from typing import Annotated

import typer

from libre_devops_helpers.cli import render
from libre_devops_helpers.cli.changes import WriteOption, report
from libre_devops_helpers.cli.options import (
    OutputOption,
    ServiceNowProfileOption,
    SortOption,
    UniqueOption,
    get_runtime,
)
from libre_devops_helpers.cli.render import Output
from libre_devops_helpers.core import brand
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.core.util import closest
from libre_devops_helpers.servicenow.config import Profile
from libre_devops_helpers.servicenow.security_incidents import (
    TABLE,
    Asked,
    Field,
    Plan,
    SecurityIncident,
    carry_out,
    read,
)

sir_app = typer.Typer(
    rich_markup_mode="markdown",
    name="sir",
    help="Security incidents: their fields and choices, the open ones, and raising one.",
    no_args_is_help=True,
)

# How many of a field's choices the fields table names before it counts the rest.
_DEFAULT_SHOWN = 40
_SCRIPT = "javascript:"


def register(group: typer.Typer) -> None:
    """Add the ``sir`` commands to ``group`` (the ``snow`` commands)."""
    group.add_typer(sir_app)


@sir_app.command("fields")
def fields_command(
    ctx: typer.Context,
    search: Annotated[
        str | None,
        typer.Argument(help="Part of a field's name or label, e.g. 'impact'.", show_default=False),
    ] = None,
    settable: Annotated[
        bool, typer.Option("--settable", help="Only the fields raise can set.")
    ] = False,
    profile: ServiceNowProfileOption = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """List every field a security incident has, as this instance defines it.

    Each field's type, the table that adds it (sn_si_incident, or sm_order and task, which
    it extends), the table a reference points into, whether raise can set it, its default,
    and how many choices it has. -o json gives the choices too; snow sir choices lists
    them. Reading the dictionary takes admin, or a role that may read sys_dictionary.
    """
    runtime = get_runtime(ctx).servicenow
    found = runtime.security_incidents(runtime.profile(profile)).fields()
    if search:
        wanted = search.casefold()
        found = [one for one in found if wanted in one.name or wanted in one.label.casefold()]
    if settable:
        found = [one for one in found if one.settable]
    render.emit(
        output,
        ["FIELD", "LABEL", "TYPE", "DEFINED ON", "REFERENCE", "SETTABLE", "DEFAULT", "CHOICES"],
        [_field_row(one) for one in found],
        [one.as_record() for one in found],
    )
    render.note(f"{len(found)} field(s)")


@sir_app.command("choices")
def choices_command(
    ctx: typer.Context,
    field_name: Annotated[
        str | None,
        typer.Argument(
            metavar="FIELD", help="A field, e.g. 'category'. Default: every field with choices."
        ),
    ] = None,
    profile: ServiceNowProfileOption = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """List the choices of a security incident's fields: the value stored and the label
    shown, and for a subcategory the category it belongs to.

    raise takes a choice by its value or its label, and a label such as '1 - High' by
    'High' alone.
    """
    runtime = get_runtime(ctx).servicenow
    found = [
        one for one in runtime.security_incidents(runtime.profile(profile)).fields() if one.choices
    ]
    if field_name is not None:
        found = [_one_field(found, field_name)]
    rows: list[list[render.Cell]] = []
    records = []
    for one in found:
        for offered in one.choices:
            rows.append([one.name, offered.value, offered.label, offered.depends_on])
            records.append(
                {
                    "field": one.name,
                    "value": offered.value,
                    "label": offered.label,
                    "depends_on": offered.depends_on or None,
                }
            )
    render.emit(output, ["FIELD", "VALUE", "LABEL", "DEPENDS ON"], rows, records)
    render.note(f"{len(rows)} choice(s)")


@sir_app.command("list")
def list_command(
    ctx: typer.Context,
    show_all: Annotated[
        bool, typer.Option("--all", help="Closed and cancelled ones too, not only open ones.")
    ] = False,
    mine: Annotated[bool, typer.Option("--mine", help="Only those assigned to you.")] = False,
    query: Annotated[
        str | None,
        typer.Option(
            "--query",
            "-q",
            help="A ServiceNow encoded query to narrow them, e.g. 'severity=1'.",
            show_default=False,
        ),
    ] = None,
    limit: Annotated[int, typer.Option("--limit", min=1, help="The most to list.")] = 100,
    profile: ServiceNowProfileOption = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """List security incidents, newest first: the open ones, unless --all."""
    runtime = get_runtime(ctx).servicenow
    found = runtime.security_incidents(runtime.profile(profile)).security_incidents(
        active_only=not show_all, mine=mine, query=query, limit=limit
    )
    render.emit(
        output,
        [
            "NUMBER",
            "SHORT DESCRIPTION",
            "STATE",
            "SEVERITY",
            "PRIORITY",
            "RISK",
            "CATEGORY",
            "ASSIGNMENT GROUP",
            "ASSIGNED TO",
            "OPENED",
        ],
        [_incident_row(one) for one in found],
        [one.as_record() for one in found],
    )
    render.note(f"{len(found)} security incident(s)")
    if len(found) == limit:
        render.note(f"there may be more: --limit {limit} stopped the list")


@sir_app.command("raise")
def raise_command(
    ctx: typer.Context,
    short_description: Annotated[
        str,
        typer.Argument(help="What happened, in a line: the short description.", show_default=False),
    ],
    description: Annotated[
        str | None,
        typer.Option("--description", "-d", help="The full description.", show_default=False),
    ] = None,
    values: Annotated[
        list[str] | None,
        typer.Option(
            "--set",
            "-s",
            metavar="FIELD=VALUE",
            help="Any other field, e.g. 'severity=High' or 'assignment_group=Security'. "
            "Repeatable.",
            show_default=False,
        ),
    ] = None,
    write: WriteOption = False,
    profile: ServiceNowProfileOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Raise a security incident.

    --set gives any field snow sir fields lists as settable. A choice is given by its value
    or its label ('category=Phishing', 'severity=High'), a reference by its sys_id or the
    name it is shown by (a group's name; a person's name, user ID or email), a list of
    either with commas between, and a date as YYYY-MM-DD HH:MM:SS in UTC. Everything is
    checked against the instance before anything is sent.

    Without --write this only says what it would raise, and exits 3. An open security
    incident with the same short description already is left alone, so a second run raises
    nothing. It is sent once: after a timeout it is not sent again, in case it was made.
    Needs sn_si.analyst (or admin).
    """
    pairs = [_pair(value) for value in values or ()]
    if description is not None:
        pairs.insert(0, ("description", description))
    runtime = get_runtime(ctx).servicenow
    selected = runtime.profile(profile)
    client = runtime.security_incidents(selected)
    plan = read(client, Asked(short_description, tuple(pairs)))
    outcome, stopped, made = carry_out(client, plan, write=write)

    def named(one: Plan) -> tuple[str, str]:
        raised = made or one.existing
        return (raised.number if raised else "(new)"), one.short_description

    report(
        output,
        [outcome],
        what="security incident",
        columns=("number", "short_description"),
        named=named,
        limit=1,
        write=write,
        stopped=stopped,
    )
    _say_where(selected, made, plan.existing)


def _pair(text: str) -> tuple[str, str]:
    """``FIELD=VALUE`` as the two."""
    name, mark, value = text.partition("=")
    if not mark or not name.strip():
        raise typer.BadParameter(f"give it as FIELD=VALUE, not {text!r}", param_hint="--set")
    return name.strip(), value


def _say_where(
    profile: Profile, made: SecurityIncident | None, existing: SecurityIncident | None
) -> None:
    """Say where the security incident raised, or the one already open, is."""
    if made is not None:
        render.note(f"raised {made.number}: {_link(profile, made)}")
    elif existing is not None:
        render.note(
            f"{existing.number} is open with that short description already: "
            f"{_link(profile, existing)}"
        )


def _link(profile: Profile, incident: SecurityIncident) -> str:
    return f"{profile.instance}/{TABLE}.do?sys_id={incident.sys_id}"


def _one_field(found: list[Field], name: str) -> Field:
    """The field called ``name``, among those with choices."""
    for one in found:
        if one.name == name:
            return one
    near = closest(name, [one.name for one in found])
    raise InputError(
        f"a security incident has no field {name!r} with choices",
        hint=(f"did you mean {near!r}? " if near else "")
        + f"{brand.command('snow sir choices')} lists every field that has some",
    )


def _field_row(one: Field) -> list[render.Cell]:
    default = "(script)" if one.default.startswith(_SCRIPT) else one.default
    count = f"{len(one.choices)} ({one.choice_kind})" if one.choices else ""
    return [
        one.name,
        one.label,
        one.kind,
        one.table,
        one.reference,
        ("yes", "green") if one.settable else ("no", "bright_black"),
        default[:_DEFAULT_SHOWN],
        count,
    ]


def _incident_row(one: SecurityIncident) -> list[render.Cell]:
    return [
        one.number,
        one.short_description,
        one.state,
        one.severity,
        one.priority,
        one.risk,
        one.category,
        one.assignment_group,
        one.assigned_to,
        one.opened_at,
    ]
