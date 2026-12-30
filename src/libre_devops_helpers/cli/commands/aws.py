"""AWS commands: who the AWS CLI's sign-in is."""

import typer

from libre_devops_helpers.cli import render
from libre_devops_helpers.cli.options import (
    AwsProfileOption,
    AwsRegionOption,
    OutputOption,
    get_runtime,
)
from libre_devops_helpers.cli.render import Output

aws_app = typer.Typer(
    rich_markup_mode="markdown",
    help="AWS: the account and identity the AWS CLI is signed in as. Signs in as the AWS "
    "CLI does, with the profile you name, and keeps nothing itself.",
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
