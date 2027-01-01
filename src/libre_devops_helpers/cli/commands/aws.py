"""AWS commands: who the AWS CLI's sign-in is, the account's regions and what is in them,
its IAM roles and who its OIDC providers let in."""

from datetime import datetime, timedelta
from typing import Annotated, Any

import typer

from libre_devops_helpers.aws import across
from libre_devops_helpers.aws.iam import (
    Condition,
    Principal,
    Role,
    Statement,
    WebIdentityTrust,
    require_path,
    unread,
    web_identity_trusts,
)
from libre_devops_helpers.aws.tagging import TaggedResource, require_resource_type, tag_filters
from libre_devops_helpers.cli import render
from libre_devops_helpers.cli.options import (
    AwsProfileOption,
    AwsRegionOption,
    OutputOption,
    SortOption,
    UniqueOption,
    get_runtime,
)
from libre_devops_helpers.cli.render import Cell, Output
from libre_devops_helpers.core import brand
from libre_devops_helpers.core.util import format_duration

aws_app = typer.Typer(
    rich_markup_mode="markdown",
    help="AWS: who the AWS CLI is signed in as, the regions the account may use, the "
    "tagged resources in them, its IAM roles and who its OIDC providers let in. Signs in "
    "as the AWS CLI does, with the profile you name, and keeps nothing itself.",
    no_args_is_help=True,
)

# How a way in through an OIDC provider is coloured, by its state.
_STATE_COLOURS = {"open": "red", "missing": "yellow"}
_ROOT_WARNING = (
    "this is the account's root user, which no policy can limit: use it to make an "
    "administrator, then sign in as that"
)


def register(app: typer.Typer) -> None:
    """Add the ``aws`` commands to ``app``."""
    app.add_typer(aws_app, name="aws")


@aws_app.command("whoami")
def whoami(
    ctx: typer.Context,
    profile: AwsProfileOption = None,
    region: AwsRegionOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Show the AWS account and identity that commands run as.

    It asks AWS itself, with the AWS CLI's own sign-in, so it also shows that the sign-in
    still works. Any identity may ask: it needs no permission.
    """
    runtime = get_runtime(ctx).aws
    chosen = runtime.profile(profile, region)
    identity = runtime.sts(chosen).caller_identity()
    data = {
        "profile": chosen.name,
        "region": chosen.region,
        "account_id": identity.account_id,
        "partition": identity.partition,
        "kind": identity.kind,
        "name": identity.name or None,
        "session": identity.session or None,
        "root": identity.root,
        "arn": identity.arn,
        "user_id": identity.user_id,
    }
    if identity.root:
        render.warn(_ROOT_WARNING)
    if output is not Output.TABLE:
        headers = ["PROFILE", "REGION", "ACCOUNT", "KIND", "NAME", "SESSION", "ARN"]
        row = [
            chosen.name or "",
            chosen.region,
            identity.account_id,
            identity.kind,
            identity.name,
            identity.session,
            identity.arn,
        ]
        render.emit(output, headers, [row], data)
        return
    render.echo(
        render.pairs(
            [
                ("Profile", chosen.label),
                ("Region", chosen.region),
                ("Account", identity.account_id),
                ("Partition", identity.partition),
                ("Kind", identity.kind),
                ("Name", identity.name),
                ("Session", identity.session),
                ("ARN", identity.arn),
                ("User id", identity.user_id),
            ]
        )
    )


@aws_app.command("regions")
def regions(
    ctx: typer.Context,
    every: Annotated[
        bool,
        typer.Option("--all", help="Also the regions the account has not turned on."),
    ] = False,
    profile: AwsProfileOption = None,
    region: AwsRegionOption = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """The regions the account may use.

    The older regions are on for every account, and the newer ones only once an account
    opts in to them. Needs account:ListRegions.
    """
    runtime = get_runtime(ctx).aws
    listed = runtime.account(runtime.profile(profile, region)).regions()
    found = [item for item in listed if every or item.enabled]
    render.emit(
        output,
        ["REGION", "STATUS"],
        [[item.name, item.status] for item in found],
        [{"region": item.name, "status": item.status, "enabled": item.enabled} for item in found],
    )


@aws_app.command("resources")
def resources(
    ctx: typer.Context,
    types: Annotated[
        list[str] | None,
        typer.Option(
            "--type",
            "-t",
            help="Only resources of this service (s3) or resource type (ec2:instance). "
            "Repeat it for more.",
        ),
    ] = None,
    tags: Annotated[
        list[str] | None,
        typer.Option(
            "--tag",
            help="Only resources with this tag: KEY=VALUE, or KEY for any value. Repeat it "
            "for more: a resource must have them all.",
        ),
    ] = None,
    all_regions: Annotated[
        bool,
        typer.Option("--all-regions", help="Every region the account may use, not one."),
    ] = False,
    profile: AwsProfileOption = None,
    region: AwsRegionOption = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """The tagged resources in a region, or in every region, with their tags.

    AWS lists a resource here once it has been tagged, so this shows what was deployed
    with tags, as Terraform's default tags do, and not what never had one. Resources of
    the services with no region (IAM, CloudFront) are listed in us-east-1. Needs
    tag:GetResources, and account:ListRegions for every region.
    """
    if all_regions and region:
        raise typer.BadParameter("give --region or --all-regions, not both")
    wanted = tag_filters(tags or [])
    kinds = [require_resource_type(item) for item in types or []]
    runtime = get_runtime(ctx).aws
    chosen = runtime.profile(profile, region)
    names = runtime.usable_regions(chosen) if all_regions else [chosen.region]
    clients = {name: runtime.tagging(chosen, name) for name in names}

    def read(name: str) -> list[TaggedResource]:
        return clients[name].resources(kinds, wanted)

    found = across(names, read)
    render.emit(
        output,
        ["REGION", "SERVICE", "TYPE", "NAME", "TAGS", "ARN"],
        [
            [item.region, item.service, item.kind, item.name, _tags(item), item.arn]
            for item in found
        ],
        [
            {
                "region": item.region or None,
                "service": item.service,
                "type": item.kind or None,
                "name": item.name,
                "account_id": item.account_id or None,
                "arn": item.arn,
                "tags": dict(item.tags),
            }
            for item in found
        ],
    )


@aws_app.command("roles")
def roles(
    ctx: typer.Context,
    path: Annotated[
        str,
        typer.Option(
            "--path", help="Only the roles whose path starts with this, such as /deploy/."
        ),
    ] = "/",
    profile: AwsProfileOption = None,
    region: AwsRegionOption = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """The account's IAM roles, and who each lets assume it.

    Who a role trusts is read from its trust policy: a service, an account, a user or
    another role, or an identity provider. The table shows whom the policy allows, and not
    what it asks of them or what a statement of it denies: -o json has each statement
    whole. Needs iam:ListRoles.
    """
    under = require_path(path)
    runtime = get_runtime(ctx).aws
    found = runtime.iam(runtime.profile(profile, region)).roles(under)
    _warn_of_unread(found)
    render.emit(
        output,
        ["NAME", "PATH", "TRUSTED BY", "MAX SESSION", "CREATED"],
        [
            [item.name, item.path, _trusted(item), _session(item), _day(item.created)]
            for item in found
        ],
        [_role_record(item) for item in found],
    )


@aws_app.command("oidc")
def oidc(
    ctx: typer.Context,
    profile: AwsProfileOption = None,
    region: AwsRegionOption = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Who may sign in to the account through its OIDC providers.

    Each role that trusts a provider is listed with the subjects and audiences its trust
    policy takes: for GitHub Actions the subject names the repository, and the branch or
    environment. A role's state is open when its policy names no subject, so that it takes
    every identity the provider signs in, and each of those is warned of. A provider no
    role trusts is unused, and a role that trusts a provider the account has not got is
    missing it.

    Only what a trust policy allows is read. Needs iam:ListRoles,
    iam:ListOpenIDConnectProviders and iam:GetOpenIDConnectProvider.
    """
    runtime = get_runtime(ctx).aws
    iam = runtime.iam(runtime.profile(profile, region))
    every = iam.roles()
    providers = iam.oidc_providers()
    found = web_identity_trusts(every, providers)
    _warn_of(every, found)
    audiences = {provider.arn: list(provider.client_ids) for provider in providers}
    render.emit(
        output,
        ["ISSUER", "ROLE", "STATE", "SUBJECT", "AUDIENCE"],
        [_trust_cells(item) for item in found],
        [_trust_record(item, audiences.get(item.provider_arn, [])) for item in found],
    )


def _warn_of_unread(every: list[Role]) -> None:
    """Name each role whose trust policy says more than the table can show."""
    for role in every:
        if unread(role):
            render.warn(
                f"{role.name}: its trust policy allows by leaving out (NotPrincipal or "
                f"NotAction), which is not read here: see it with "
                f"'{brand.command('aws roles -o json')}'"
            )


def _warn_of(every: list[Role], found: list[WebIdentityTrust]) -> None:
    """Say what the list cannot: a trust policy it does not read all of, and each role
    that takes anyone a provider signs in."""
    _warn_of_unread(every)
    for trust in found:
        if trust.state == "open":
            render.warn(
                f"{trust.role} takes any identity {trust.issuer} signs in: its trust "
                "policy names no subject"
            )


def _trust_cells(trust: WebIdentityTrust) -> list[Cell]:
    return [
        trust.issuer,
        trust.role,
        (trust.state, _STATE_COLOURS.get(trust.state)),
        ", ".join(trust.subjects),
        ", ".join(trust.audiences),
    ]


def _trust_record(trust: WebIdentityTrust, provider_audiences: list[str]) -> dict[str, Any]:
    return {
        "issuer": trust.issuer,
        "provider_arn": trust.provider_arn,
        "provider_exists": trust.known,
        "provider_audiences": provider_audiences,
        "role": trust.role or None,
        "role_arn": trust.role_arn or None,
        "state": trust.state,
        "open": trust.open,
        "subjects": list(trust.subjects),
        "audiences": list(trust.audiences),
        "conditions": [_condition(item) for item in trust.conditions],
    }


def _role_record(role: Role) -> dict[str, Any]:
    return {
        "name": role.name,
        "path": role.path,
        "arn": role.arn,
        "id": role.id,
        "description": role.description or None,
        "created": role.created.isoformat() if role.created else None,
        "max_session_seconds": role.max_session,
        "service_linked": role.service_linked,
        "trusted_by": [_principal(item) for item in role.trusted],
        "trust": [_statement(item) for item in role.trust],
    }


def _statement(statement: Statement) -> dict[str, Any]:
    return {
        "effect": statement.effect,
        "principals": [_principal(item) for item in statement.principals],
        "actions": list(statement.actions),
        "conditions": [_condition(item) for item in statement.conditions],
        "negated": statement.negated,
    }


def _principal(principal: Principal) -> dict[str, str]:
    return {"kind": principal.kind, "value": principal.value}


def _condition(condition: Condition) -> dict[str, Any]:
    return {
        "operator": condition.operator,
        "key": condition.key,
        "values": list(condition.values),
    }


def _trusted(role: Role) -> str:
    """Whom a role's trust policy allows in, on one line: a star is anyone at all."""
    names = ["anyone" if item.value == "*" else item.value for item in role.trusted]
    return ", ".join(names)


def _session(role: Role) -> str:
    """How long a session of the role may last, or nothing when AWS did not say."""
    if role.max_session is None:
        return ""
    return format_duration(timedelta(seconds=role.max_session))


def _day(value: datetime | None) -> str:
    """The day something was made, in UTC, or nothing when AWS did not say."""
    return f"{value:%Y-%m-%d}" if value else ""


def _tags(resource: TaggedResource) -> str:
    """A resource's tags on one line, in the order AWS gives them."""
    return ", ".join(f"{key}={value}" for key, value in resource.tags.items())
