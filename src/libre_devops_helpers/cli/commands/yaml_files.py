"""The yaml commands: show YAML tidy or as JSON, get values out of it, and check it.

For YAML from anywhere: a pipeline, a Kubernetes manifest, a config file, a folder of them.
It is read as YAML 1.2 reads it (core.yaml_reader), so yes, on, 12:30 and 2026-09-24 stay
text, as they do for yq; anchors and merges are filled in; and a custom tag, such as
GitLab's !reference, is refused rather than guessed at. Paths are core.field_paths', as the
json commands' are. check (core.yaml_check) says where other readers, Terraform's
yamldecode above all, read it differently.
"""

from pathlib import Path
from typing import Annotated, Any

import typer

from libre_devops_helpers.cli import documents, render
from libre_devops_helpers.cli.exits import ATTENTION
from libre_devops_helpers.cli.options import OutputOption, SchemaOption, SortOption, UniqueOption
from libre_devops_helpers.cli.render import Output
from libre_devops_helpers.core import brand, field_paths, yaml_check, yaml_reader
from libre_devops_helpers.core.errors import InputError

yaml_app = typer.Typer(
    rich_markup_mode="markdown",
    name="yaml",
    help="YAML from anywhere: show it tidy or as JSON, get values out of it, and check it.",
    no_args_is_help=True,
)

# A folder stands for every file under it with one of these.
SUFFIXES = (".yaml", ".yml")


def register(app: typer.Typer) -> None:
    """Add the ``yaml`` group to ``app``: ``show``, ``get`` and ``check``."""
    app.add_typer(yaml_app)


SortKeysOption = Annotated[bool, typer.Option("--sort-keys", help="Sort map keys.")]
IndentOption = Annotated[int, typer.Option("--indent", min=0, max=8, help="Spaces per level.")]
ColourOption = Annotated[
    bool | None,
    typer.Option(
        "--colour/--no-colour",
        help="Colour it, e.g. for less -R. Default: on a terminal, unless NO_COLOR is set.",
        show_default=False,
    ),
]


@yaml_app.command("show")
def show(
    file: Annotated[
        Path | None,
        typer.Argument(
            metavar="[FILE]",
            help="A YAML file, of one document or several. Omit, or pass -, to read stdin.",
            show_default=False,
        ),
    ] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Write it as JSON instead.")] = False,
    sort_keys: SortKeysOption = False,
    compact: Annotated[
        bool,
        typer.Option("--compact", "-c", help="With --json: one line per document, no spaces."),
    ] = False,
    indent: IndentOption = 2,
    colour: ColourOption = None,
) -> None:
    """Show YAML from stdin or a file tidy, in colour on a terminal, or as JSON.

    It writes what a YAML reader gets from it: anchors and merges filled in, each value
    typed as YAML 1.2 types it, and comments left out. So ldo yaml show pipeline.yml shows
    what a job really holds after its anchors, and --json gives it to jq.

    A value YAML 1.1 read differently (yes, on, 010, 12:30) is quoted, so it reads the same
    either way. Errors name the line and column.
    """
    if compact and not as_json:
        raise InputError("--compact is for JSON: give --json with it")
    source = file or Path("-")
    found = _load(source, _read(source))
    if as_json:
        for document in found:
            documents.refuse_non_finite(
                document, source=documents.label(source), hint="leave out --json to see it as YAML"
            )
    documents.write(found, documents.Layout(sort_keys, compact, indent, not as_json, colour))


@yaml_app.command("get")
def get(
    source: Annotated[
        Path,
        typer.Argument(
            metavar="SOURCE",
            help="A YAML file, a folder (every .yaml and .yml file under it), or - for stdin.",
            show_default=False,
        ),
    ],
    path: Annotated[
        str,
        typer.Argument(
            metavar="PATH",
            help="What to get: jobs.build.steps, steps[0], steps[-1] (the last), "
            'steps[].name (each step\'s), ["key.with.dots"], or . for all of it.',
            show_default=False,
        ),
    ],
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: Annotated[
        Output | None,
        typer.Option(
            "--output",
            "-o",
            help="A table (FILE, PATH, VALUE) in this shape, instead of the values alone. "
            "Always a table for a folder.",
            show_default=False,
        ),
    ] = None,
) -> None:
    """Get values out of YAML, ready to pipe on.

    From a file or stdin, each value comes out on its own: text as it is, with no quotes or
    escapes, and anything else as JSON. So ldo yaml get deploy.yaml spec.template.spec
    gives a pod's spec to jq.

    From a folder, or with -o, a table of each file, the path each value is at, and the
    value, e.g. ldo yaml get .github/workflows on.push.branches.
    """
    steps = field_paths.parse(path)
    files = documents.files_under([source], SUFFIXES)
    if source.is_dir() or output is not None:
        documents.get_table(files, steps, _load_file, output or Output.TABLE)
        return
    documents.print_values(documents.matches(_load(source, _read(source)), steps), source)


@yaml_app.command("check")
def check(
    files: Annotated[
        list[Path],
        typer.Argument(
            help="YAML files, folders (every .yaml and .yml file under each), or - for stdin.",
            show_default=False,
        ),
    ],
    strict: Annotated[bool, typer.Option("--strict", help="Warnings fail the check too.")] = False,
    schema: SchemaOption = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Check YAML for what stops it being read, and for what its readers read differently.

    Errors: what is not YAML, or is refused (a custom tag such as !Ref, a tab in the
    indentation, a key that is not text), with its line and column. A file has one at
    most: reading stops there.

    Warnings, each naming what the readers make of it. Terraform's yamldecode reads yes,
    no, on, off, y and n as booleans (keys too, so on and yes are one key), rewrites the
    date 2026-09-24 as 2026-09-24T00:00:00Z, and refuses .nan. YAML 1.1 (PyYAML, Ansible)
    reads 010 as 8 and 12:30 as 750. A key given twice is kept once. Quoting a value keeps
    it text everywhere.

    With --schema, each document is checked against a JSON Schema too, and each problem
    placed at the key or value at fault: a key the schema does not have (naming the key
    meant, when one is close), a value it does not allow, a key it needs. What the schema
    marks deprecated is a warning. A schema using what this cannot check (a $ref to another
    file or a URL, unevaluatedProperties) is refused, naming it.

    Exits 3 on an error, or with --strict a warning, so a build step can gate on it, e.g.
    ldo yaml check custom-detections/ --schema schema/custom-detection.schema.json --strict.
    """
    paths = documents.files_under(files, SUFFIXES)
    rules = documents.read_schema(schema)
    found = [(path, note) for path in paths for note in yaml_check.check(_read(path), rules)]
    errors, warnings = documents.check_table(found, len(paths), output)
    if errors or (strict and warnings):
        raise typer.Exit(ATTENTION)


def _read(source: Path) -> str:
    return documents.read_text(
        source,
        what="YAML",
        hint=f"pipe some in, or name a file, e.g. {brand.COMMAND} yaml show pipeline.yml",
    )


def _load_file(file: Path) -> list[Any]:
    return _load(file, _read(file))


def _load(source: Path, text: str) -> list[Any]:
    """The documents in ``text``, each warning the reader had noted on stderr."""
    try:
        parsed = yaml_reader.parse(text)
    except InputError as exc:
        prefix = "" if str(source) == "-" else f"{source}: "
        raise InputError(f"{prefix}{exc}", hint=exc.hint) from None
    for note in parsed.notes:
        render.warn(f"{documents.label(source)}:{note.line}:{note.column}: {note.message}")
    return parsed.documents
