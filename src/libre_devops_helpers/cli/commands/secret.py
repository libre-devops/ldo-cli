"""Secret commands: keep a password or token in the operating system's keychain.

A profile names a kept secret (``password_keychain``, ``client_secret_keychain`` or
``token_keychain``), so the config file never holds one and neither does the environment.
"""

import sys
from dataclasses import dataclass
from typing import Annotated, Any

import typer

from libre_devops_helpers.cli import render
from libre_devops_helpers.cli.options import OutputOption, SortOption, UniqueOption, get_runtime
from libre_devops_helpers.cli.render import Output
from libre_devops_helpers.cli.runtime import Runtime
from libre_devops_helpers.core import brand
from libre_devops_helpers.core.errors import AuthError, InputError, NotFoundError
from libre_devops_helpers.core.keychain import checked_name
from libre_devops_helpers.microsoft.auth.factory import SECRET_VARIABLE

secret_app = typer.Typer(
    rich_markup_mode="markdown",
    name="secret",
    help="Passwords and tokens kept in Windows Credential Manager, the macOS keychain or the "
    "Linux keyring, for a profile to name.",
    no_args_is_help=True,
)

NameArgument = Annotated[
    str, typer.Argument(help="What to call the secret: lowercase letters, digits, - and _.")
]
# A terminal hands over about this much of one typed line at the least (macOS; Linux four
# times it), and drops the rest without a word.
_TYPED_LIMIT = 1000


def register(app: typer.Typer) -> None:
    """Add the ``secret`` commands to ``app``."""
    app.add_typer(secret_app)


@secret_app.command("set")
def set_secret(
    ctx: typer.Context,
    name: NameArgument,
    stdin: Annotated[
        bool, typer.Option("--stdin", help="Read the secret from standard input.")
    ] = False,
) -> None:
    """Save a secret under a name, asking for it without showing it.

    It goes in Windows Credential Manager, the macOS keychain or the Linux keyring, where
    only your own account can read it, and replaces any saved under that name. Then name it
    in a profile, never the secret itself: password_keychain = "snow-dev" for ServiceNow,
    token_keychain for Atlassian, client_secret_keychain for a Microsoft or ServiceNow app.
    An environment variable that a profile reads still wins.
    """
    runtime = get_runtime(ctx)
    checked_name(name)
    value = _piped() if stdin else _typed(runtime, name)
    if value != value.strip():
        render.warn("the secret starts or ends with a space, which is kept")
    keychain = runtime.keychain()
    keychain.save(name, value)
    render.note(
        f"Saved {name} in {keychain.title}. {brand.command(f'secret delete {name}')} removes it."
    )


@secret_app.command("get")
def get_secret(
    ctx: typer.Context,
    name: NameArgument,
    raw: Annotated[bool, typer.Option("--raw", help="Print only the secret, for piping.")] = False,
    output: OutputOption = Output.TABLE,
) -> None:
    """Say whether a secret is saved, and where. The secret itself is shown only with --raw."""
    keychain = get_runtime(ctx).keychain()
    value = keychain.load(checked_name(name))
    if value is None:
        raise NotFoundError(
            f"no secret is saved as {name!r} in {keychain.title}",
            hint=f"save it with {brand.command(f'secret set {name}')}",
        )
    if raw:
        typer.echo(value.encode())  # UTF-8 whatever the terminal's own encoding
        return
    render.emit(
        output,
        ["NAME", "SAVED", "KEPT IN"],
        [[name, render.yes_no(True), keychain.title]],
        {"name": name, "saved": True, "kept_in": keychain.title},
    )


@secret_app.command("list")
def list_secrets(
    ctx: typer.Context,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """List the secrets the config file's profiles name, and whether each is saved.

    It shows names only. FROM says what a command would use now: the environment variable,
    which wins when it is set, or the keychain.
    """
    runtime = get_runtime(ctx)
    uses = _uses(runtime)
    saved = _saved(runtime, {use.name for use in uses})
    rows: list[list[render.Cell]] = []
    records: list[dict[str, Any]] = []
    for use in uses:
        overridden = bool(runtime.environ.get(use.variable))
        source = "environment" if overridden else "keychain" if saved[use.name] else None
        records.append(
            {
                "name": use.name,
                "saved": saved[use.name],
                "vendor": use.vendor,
                "profile": use.profile,
                "setting": use.setting,
                "variable": use.variable,
                "from": source,
            }
        )
        rows.append(
            [
                use.name,
                render.yes_no(saved[use.name]),
                f"{use.vendor} {use.profile}",
                use.setting,
                use.variable,
                source or ("nothing", "yellow"),
            ]
        )
    render.emit(output, ["NAME", "SAVED", "PROFILE", "SETTING", "VARIABLE", "FROM"], rows, records)
    if not rows:
        render.note(
            "No profile names a secret in the keychain. "
            f"{brand.command('secret set --help')} says how to."
        )


@secret_app.command("delete")
def delete_secret(ctx: typer.Context, name: NameArgument) -> None:
    """Remove a saved secret from this machine. It does not change the password itself."""
    keychain = get_runtime(ctx).keychain()
    if keychain.delete(checked_name(name)):
        render.note(f"Removed {name} from {keychain.title}.")
    else:
        render.note(f"No secret was saved as {name}.")


@dataclass(frozen=True)
class _Use:
    """A profile's setting that names a kept secret, and the variable that wins over it."""

    vendor: str
    profile: str
    setting: str
    name: str
    variable: str


def _uses(runtime: Runtime) -> list[_Use]:
    """Every secret the config file's profiles name, in the file's order."""
    found: list[tuple[str, str, str, str | None, str]] = []
    microsoft = runtime.microsoft.optional_config()
    for profile in microsoft.profiles.values() if microsoft else ():
        name = profile.client_secret_keychain
        found.append(("microsoft", profile.name, "client_secret_keychain", name, SECRET_VARIABLE))
    for snow in runtime.servicenow.profiles():
        password, app = snow.password_keychain, snow.client_secret_keychain
        found += [
            ("servicenow", snow.name, "password_keychain", password, snow.password_env),
            ("servicenow", snow.name, "client_secret_keychain", app, snow.client_secret_env),
        ]
    for site in runtime.atlassian.profiles():
        found.append(
            ("atlassian", site.name, "token_keychain", site.token_keychain, site.token_env)
        )
    return [
        _Use(vendor, owner, setting, name, variable)
        for vendor, owner, setting, name, variable in found
        if name
    ]


def _saved(runtime: Runtime, names: set[str]) -> dict[str, bool | None]:
    """Whether each of ``names`` is saved: None, with a warning, once the keychain cannot be
    read, since a variable can still stand in for it."""
    found: dict[str, bool | None] = dict.fromkeys(names)
    if names:
        keychain = runtime.keychain()
        try:
            for name in sorted(names):
                found[name] = keychain.load(name) is not None
        except AuthError as exc:
            render.warn(str(exc))
    return found


def _typed(runtime: Runtime, name: str) -> str:
    """The secret, typed or pasted when asked for."""
    if not runtime.interactive():
        raise InputError(
            "there is no terminal to ask for the secret on",
            hint=f"pipe it in: {brand.command(f'secret set {name} --stdin')}",
        )
    value = runtime.ask(f"Secret to save as {name}", True)
    # Ctrl+V does not paste in every terminal. Nothing shows at a hidden prompt, so what it
    # typed instead would be saved, and refused somewhere else later.
    if any(character < " " or character == "\x7f" for character in value):
        raise InputError(
            "that has a control character in it, which is what Ctrl+V types in some terminals",
            hint="paste with a right click, Shift+Insert or Ctrl+Shift+V, or pipe it in with "
            "--stdin",
        )
    if len(value.encode("utf-8", "surrogatepass")) >= _TYPED_LIMIT:
        raise InputError(
            "that is long enough for the terminal to have cut it short",
            hint="pipe it in with --stdin, which takes all of it",
        )
    return value


def _piped() -> str:
    """The secret on standard input, without the line ending after it."""
    if sys.stdin.isatty():
        raise InputError("nothing is piped in", hint="leave out --stdin to be asked for it")
    try:
        # Read as UTF-8 whatever the system's own encoding, which would turn some characters
        # into others without a word.
        piped = sys.stdin.buffer.read().decode("utf-8-sig")
    except UnicodeDecodeError:
        raise InputError("what is piped in is not UTF-8 text") from None
    return piped.removesuffix("\n").removesuffix("\r")
