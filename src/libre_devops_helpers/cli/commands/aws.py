"""AWS commands: who the AWS CLI's sign-in is, the account's regions and what is in them."""

from typing import Annotated

import typer

from libre_devops_helpers.aws import across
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
from libre_devops_helpers.cli.render import Output

aws_app = typer.Typer(
    rich_markup_mode="markdown",
    help="AWS: who the AWS CLI is signed in as, the regions the account may use and the "
    "tagged resources in them. Signs in as the AWS CLI does, with the profile you name, "
    "and keeps nothing itself.",
    no_args_is_help=True,
)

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


def _tags(resource: TaggedResource) -> str:
    """A resource's tags on one line, in the order AWS gives them."""
    return ", ".join(f"{key}={value}" for key, value in resource.tags.items())
