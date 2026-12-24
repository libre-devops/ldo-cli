"""The layout of policy and test files: the one ``terraform fmt`` gives Terraform's own.

``terraform fmt`` passes over these files, going by their ending, and tfpolicy has no command
for it. So each is formatted in a copy whose name has an ending ``terraform fmt`` takes.
"""

from __future__ import annotations

import os
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from libre_devops_helpers.core import brand
from libre_devops_helpers.core.errors import CommandError
from libre_devops_helpers.core.process import CommandRunner, Outcome
from libre_devops_helpers.core.text_files import TextFile, read_text, write_text
from libre_devops_helpers.terraform.policy.files import Tree
from libre_devops_helpers.terraform.policy.findings import FMT, NOT_FORMATTED, Finding, Report
from libre_devops_helpers.terraform.policy.scratch import scratch


@dataclass(frozen=True)
class Laid:
    """A file, and its ``text`` in the layout of terraform fmt: None when terraform cannot
    read it, and then ``said`` is what it says of it."""

    path: Path
    file: TextFile
    text: str | None
    said: str = ""

    @property
    def formatted(self) -> bool:
        """Whether it has that layout already."""
        return self.text == self.file.text


def lay_out(tool: CommandRunner, paths: Sequence[Path]) -> list[Laid]:
    """The files at ``paths`` as ``tool``, terraform or tofu, lays them out. None is changed."""
    # A linked file is read, and so later written, where it is, and stays linked.
    files = [read_text(path.resolve() if path.is_symlink() else path) for path in paths]
    laid: list[Laid] = []
    with scratch() as folder:
        copies = [_copy(folder / f"{number:06}", file) for number, file in enumerate(files)]
        refused = _format(tool, folder, copies)
        for path, file, copy in zip(paths, files, copies, strict=True):
            if copy in refused:
                laid.append(Laid(path, file, None, _renamed(refused[copy], copy, path)))
            else:
                laid.append(Laid(path, file, read_text(copy).text))
    return laid


def format_files(tool: CommandRunner, tree: Tree, *, write: bool) -> list[Laid]:
    """Every policy and test file of ``tree`` in that layout, written where it was not unless
    ``write`` is false. A CommandError, with none of them written, when ``tool`` cannot read
    one."""
    laid = lay_out(tool, list(tree.sources))
    unread = [item for item in laid if item.text is None]
    if unread:
        why = "\n".join(_why_unread(tree, item) for item in unread)
        raise CommandError(
            f"{tool.name} fmt cannot read every file, so none is changed:\n{why}",
            hint="put right what it says, then run it again",
        )
    for item in laid:
        if write and item.text is not None and not item.formatted:
            write_text(item.file, item.text)
    return laid


def _why_unread(tree: Tree, laid: Laid) -> str:
    """Why a file cannot be read: in one line when it is known here, as terraform says dozens
    for a string that is not closed; else what terraform says."""
    error = tree.sources[laid.path].error
    return laid.said if error is None else f"{laid.path}: {error}"


def unformatted(tool: CommandRunner, tree: Tree) -> Report:
    """The files of ``tree`` that ``tool`` would lay out otherwise, apart from any that cannot
    be read, which ``lint`` finds."""
    paths = [path for path, source in tree.sources.items() if source.error is None]
    found = [laid for laid in lay_out(tool, paths) if not laid.formatted]
    return Report(
        tuple(Finding(FMT, laid.path, None, NOT_FORMATTED, _message(tool, laid)) for laid in found),
        tuple(laid.said for laid in found if laid.text is None),
    )


def _message(tool: CommandRunner, laid: Laid) -> str:
    if laid.text is None:
        return f"{tool.name} fmt cannot read it. Put right what it says."
    command = brand.command("terraform policy fmt")
    return f"it is not in the layout {tool.name} fmt gives. {command} puts it right."


def _renamed(said: str, copy: Path, path: Path) -> str:
    """What terraform ``said`` of a copy, with the ``path`` of the file in the copy's place. It
    names one as "on", then the way to it from the current folder."""
    name = re.escape(os.path.join(copy.parent.name, copy.name))
    return re.sub(rf"(?<=\bon ).*{name}", lambda _found: str(path), said)


def _copy(folder: Path, file: TextFile) -> Path:
    """A copy of ``file`` in a new ``folder`` of its own, by its own name. terraform passes over
    a name that starts with a dot."""
    folder.mkdir()
    copy = folder / f"{file.path.name.lstrip('.')}.tf"
    copy.write_bytes(file.text.encode("utf-8"))
    return copy


def _format(tool: CommandRunner, folder: Path, copies: Sequence[Path]) -> dict[Path, str]:
    """Format every copy: those ``tool`` cannot read, each with what it says of it."""
    if _fmt(tool, folder, "-recursive").code == 0:
        return {}
    # One it cannot read fails the run, so each is tried alone. So is one there is nothing
    # wrong with: when that fails too, it is the tool that does not work.
    control = _fmt(tool, _copy(folder / "control", TextFile(Path("control"), "a = 1\n")).parent)
    if control.code:
        raise CommandError(
            f"{tool.name} fmt failed: {tool.clean_stderr(control.text)}",
            hint=f"check that {tool.name} works by itself",
        )
    tried = {copy: _fmt(tool, copy.parent) for copy in copies}
    return {copy: outcome.text for copy, outcome in tried.items() if outcome.code}


def _fmt(tool: CommandRunner, folder: Path, *options: str) -> Outcome:
    """Format the copies in ``folder``. -chdir would name it too, but a version manager, such as
    tenv, then looks there for the version to run, and misses the one the module asks for.

    terraform makes its own way to the folder from PWD, which goes wrong when a link led to the
    current folder, so it is told where that really is."""
    return tool.attempt("fmt", "-list=false", *options, str(folder), env={"PWD": os.getcwd()})
