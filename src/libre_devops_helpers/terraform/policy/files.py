"""Policies and their tests on disk: which files they are, which folders hold them, and which
tests belong to which policies.

tfpolicy reads one folder at a time, never looks below it, and says nothing about a folder
with no policies or a file whose name is nearly right. So all of that is worked out here.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from functools import cache
from itertools import chain
from pathlib import Path
from typing import NoReturn

from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.core.text_files import NotTextError, read_text
from libre_devops_helpers.terraform.policy.reader import Block, Body, UnreadableError, read

POLICY_ENDING = ".policy.hcl"
TEST_ENDING = ".policytest.hcl"
_HCL_ENDINGS = (POLICY_ENDING, TEST_ENDING)
# tfpolicy reads these too; nothing here does, beyond copying them with the rest.
JSON_ENDINGS = (".policy.json", ".policytest.json")
# The folder of the policies when none is named, and that of their tests beside it.
POLICIES = Path("policies")
_TESTS = "tests"
# The blocks that are policies.
_POLICY_BLOCKS = ("resource_policy", "module_policy", "provider_policy")
# A name close enough to a policy's or a test's to have been meant as one. Terraform has
# files of its own that may say policy too, such as x.policy.tftest.hcl.
_NEAR = re.compile(r"\.(tf)?polic[\w-]*(\.tests?)?\.(hcl|json|tf\b)", re.IGNORECASE)


@dataclass(frozen=True)
class Source:
    """A policy or test file: its ``text`` and what is in it, or, with nothing in it, the
    ``error`` that says why it cannot be read."""

    path: Path
    text: str
    body: Body
    error: UnreadableError | None = None

    @property
    def is_test(self) -> bool:
        """Whether it is a test file rather than a policy file."""
        return self.path.name.endswith(TEST_ENDING)

    @property
    def policies(self) -> list[Block]:
        """The policies in it, in the order of the text."""
        return self.body.of(*_POLICY_BLOCKS)


@dataclass(frozen=True)
class Folder:
    """A folder that holds policies, which is one run of tfpolicy: its ``path`` and its
    policy files; the folder its tests are looked for in, and the test files there; and
    ``files``, every file in either that tfpolicy may read, JSON included."""

    path: Path
    tests_path: Path
    policies: tuple[Source, ...]
    tests: tuple[Source, ...]
    files: tuple[Path, ...]


@dataclass(frozen=True)
class Tree:
    """The policies at or below ``root``, and their tests at or below ``tests_root``.

    ``files`` is every file named like either, folder by folder; ``sources`` is what is in
    those of them whose name has the exact ending; ``folders`` is each folder of policies;
    ``strays`` is the test files that belong to none of them; and ``links`` is the linked
    folders, which are not followed.
    """

    root: Path
    tests_root: Path
    files: tuple[Path, ...]
    sources: dict[Path, Source]
    folders: tuple[Folder, ...]
    strays: tuple[Source, ...]
    links: tuple[Path, ...]

    def policies_for(self, test: Path) -> Path:
        """The folder the targets of the test file at ``test`` start from: the same place
        below ``root`` as it has below ``tests_root``, or its own folder outside that."""
        for spelling in (os.path.abspath, _real):  # as the paths are written, then as they lead
            folder, top = Path(spelling(test.parent)), Path(spelling(self.tests_root))
            if folder.is_relative_to(top):
                return self.root / folder.relative_to(top)
        return test.parent


def find(root: Path = POLICIES, tests: Path | None = None) -> Tree:
    """The policies at or below ``root``, and their tests at or below ``tests``: when that is
    None, the folder ``tests`` beside ``root`` if it holds any, else ``root`` itself.

    Hidden folders are passed over, and so are linked ones, apart from ``root`` and ``tests``
    themselves. An InputError when a folder is not there, a file cannot be opened, or there are
    no policies, as nothing would have been checked.
    """
    _require_folder(root, hint="name the folder the policies are in")
    if tests is not None:
        _require_folder(tests, hint="name the folder the tests are in, laid out as the policies")
    tests_root = _beside(root) if tests is None else tests
    here, links = _listed(root)
    there, more_links = _listed(tests_root)
    load = cache(_load)  # each file is read once
    folders: list[Folder] = []
    for path, held in here.items():
        if _ending(held, POLICY_ENDING):
            tests_path = tests_root / path.relative_to(root)
            folders.append(_gather(load, path, held, tests_path, there.get(tests_path, [])))
    if not folders:
        raise InputError(
            f"No policies (files ending {POLICY_ENDING}) in {root} or its subfolders",
            hint="name the folder they are in; hidden and linked folders are passed over",
        )
    looked_at = {_real(path) for path in here}  # one of the two may be the other, or inside it
    apart = [held for path, held in there.items() if _real(path) not in looked_at]
    links += [link for link in more_links if _real(link.parent) not in looked_at]
    files = tuple(chain(*here.values(), *apart))
    sources = {path: load(path) for path in _ending(files, *_HCL_ENDINGS)}
    used = {_real(folder.tests_path) for folder in folders if folder.tests}
    strays = tuple(
        source
        for source in sources.values()
        if source.is_test and _real(source.path.parent) not in used
    )
    return Tree(root, tests_root, files, sources, tuple(folders), strays, tuple(links))


def _gather(
    load: Callable[[Path], Source],
    path: Path,
    files: list[Path],
    tests_path: Path,
    tests: list[Path],
) -> Folder:
    """The folder of policies at ``path``, which holds ``files``, and the tests of it among
    ``tests``, the files at ``tests_path``."""
    return Folder(
        path,
        tests_path,
        tuple(load(file) for file in _ending(files, POLICY_ENDING)),
        tuple(load(file) for file in _ending(tests, TEST_ENDING)),
        tuple(_ending(dict.fromkeys([*files, *tests]), *_HCL_ENDINGS, *JSON_ENDINGS)),
    )


def _ending(files: Iterable[Path], *endings: str) -> list[Path]:
    return [file for file in files if file.name.endswith(endings)]


def _require_folder(path: Path, *, hint: str) -> None:
    if not path.is_dir():
        what = "not a folder" if path.exists() else "no such folder"
        raise InputError(f"{what}: {path}", hint=hint)


def _beside(root: Path) -> Path:
    """The folder ``tests`` beside ``root``, when a test is in it or below; else ``root``."""
    beside = Path(os.path.normpath(root / os.pardir / _TESTS))
    if beside.is_dir() and _ending(chain(*_listed(beside)[0].values()), TEST_ENDING):
        return beside
    return root


def _listed(root: Path) -> tuple[dict[Path, list[Path]], list[Path]]:
    """Every folder at or below ``root`` with the files in it named like a policy or a test,
    and the linked folders below it, which are not followed. Hidden ones, such as .terraform
    and .git, are in neither. A folder that cannot be listed is an error."""
    held: dict[Path, list[Path]] = {}
    links: list[Path] = []
    for path, subfolders, names in os.walk(root, onerror=_unlisted):
        folder = Path(path)
        held[folder] = [folder / name for name in sorted(names) if _NEAR.search(name)]
        shown = sorted(name for name in subfolders if not name.startswith("."))
        subfolders[:] = [name for name in shown if not _is_link(folder / name)]
        links += [folder / name for name in shown if name not in subfolders]
    return held, links


def _is_link(folder: Path) -> bool:
    """Whether a folder leads to another place than its own, as a junction does on Windows."""
    return _real(folder) != os.path.join(_real(folder.parent), folder.name)


def _unlisted(error: OSError) -> NoReturn:
    raise InputError(f"cannot read {error.filename}: {error.strerror or error}") from None


def _load(path: Path) -> Source:
    try:
        text = read_text(path).text
    except NotTextError as exc:
        return Source(path, "", Body(), UnreadableError(exc.line, "this is not UTF-8 text"))
    try:
        return Source(path, text, read(text))
    except UnreadableError as exc:
        return Source(path, text, Body(), exc)


def _real(folder: Path | str) -> str:
    """Where a path leads: one spelling, to tell whether two are the same folder."""
    return os.path.realpath(folder)
