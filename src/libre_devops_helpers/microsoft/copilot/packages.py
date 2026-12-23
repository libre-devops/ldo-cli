"""What ``copilot validate`` is given, read: folders, zips and files, each found to be one of
the things it checks.

- A Microsoft 365 app package: a folder or a zip with ``manifest.json`` at its root.
- A Security Store package: a zip (or a folder) with ``PackageManifest.yaml`` at its root.
- An agent skill: a folder or a zip with ``SKILL.md`` at its root (Agent Builder's upload).
- A Security Copilot manifest: a YAML or JSON file with a ``Descriptor``.
- An app manifest, a declarative agent or an API plugin file, on its own.

A folder that is none of these is searched (not into hidden folders) for any of them, so a
folder of rendered agents is checked whole. A package's files are read into a ``Bundle``,
by their paths inside it, so a folder and a zip are checked alike.
"""

from __future__ import annotations

import io
import json
import zipfile
import zlib
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from libre_devops_helpers.core import yaml_reader
from libre_devops_helpers.core.errors import InputError

APP_PACKAGE = "app package"
STORE_PACKAGE = "Security Store package"
SKILL = "skill"
SECURITY_COPILOT = "Security Copilot manifest"
APP_MANIFEST_FILE = "app manifest"
DECLARATIVE_AGENT = "declarative agent"
API_PLUGIN = "API plugin"
UNKNOWN = "unknown"

APP_MANIFEST = "manifest.json"
STORE_MANIFEST = "PackageManifest.yaml"
SKILL_FILE = "SKILL.md"
# Files read from a folder or a zip: past this, a package is too big for any route.
MAX_FILE = 64 * 1024 * 1024
# What a zip's files may come to unpacked: they are read into memory together.
MAX_UNPACKED = 256 * 1024 * 1024
# What reading a zip's member raises when it is damaged, encrypted (RuntimeError) or packed in
# a way Python cannot unpack (NotImplementedError, which is a RuntimeError).
_BAD_ZIP = (
    zipfile.BadZipFile,
    zlib.error,
    EOFError,
    OSError,
    RuntimeError,
    UnicodeDecodeError,
)
# How deep a folder that is not a package is searched for packages.
MAX_DEPTH = 6
DATA_SUFFIXES = (".json", ".yaml", ".yml")


@dataclass
class Bundle:
    """The files of a package, by their paths inside it with forward slashes, and how a
    finding names it: ``shown`` is the folder or the zip, and a file in a zip is
    ``archive.zip!member``. ``size`` is a zip's own size."""

    shown: str
    files: dict[str, bytes] = field(default_factory=dict)
    zipped: bool = False
    size: int = 0
    # Files too big to read, by path, with their size.
    skipped: dict[str, int] = field(default_factory=dict)

    def name(self, member: str) -> str:
        """How a finding names the file ``member`` of this package."""
        if self.zipped:
            return f"{self.shown}!{member}"
        return str(Path(self.shown) / member) if member else self.shown

    def has(self, member: str) -> bool:
        """Whether the package holds the file ``member``."""
        return member in self.files

    def text(self, member: str) -> str:
        """The file ``member`` as text: an InputError when it is not UTF-8, or was too big
        to read."""
        if member not in self.files:
            raise InputError(f"{self.name(member)} is too big to check")
        try:
            return self.files[member].decode("utf-8-sig")
        except UnicodeDecodeError:
            raise InputError(f"{self.name(member)} is not UTF-8 text") from None

    def under(self, folder: str) -> dict[str, bytes]:
        """The files under ``folder`` (a path inside the package), by their paths there."""
        prefix = folder.rstrip("/") + "/" if folder.strip("/") else ""
        return {
            member[len(prefix) :]: data
            for member, data in self.files.items()
            if member.startswith(prefix)
        }


@dataclass(frozen=True)
class Target:
    """One thing found to check: its ``kind``, the package it is (or is in), and for a
    single file, which member of the bundle it is."""

    kind: str
    bundle: Bundle
    member: str = ""


def find(path: Path) -> list[Target]:
    """What ``path`` holds to check: an InputError when it is not there, and when a folder
    holds nothing this checks."""
    if not path.exists():
        raise InputError(f"{path} does not exist", hint="name agent folders, zips or files")
    if path.is_dir():
        found = list(_in_folder(path, 0))
        if not found:
            raise InputError(
                f"{path} holds nothing this checks",
                hint="name a folder or zip with manifest.json, PackageManifest.yaml or "
                "SKILL.md at its root, or a Security Copilot manifest",
            )
        return found
    return [_file(path)]


def _in_folder(folder: Path, depth: int) -> Iterator[Target]:
    marked = _marked(folder)
    if marked is not None:
        yield marked
        return
    if depth >= MAX_DEPTH:
        return
    for child in sorted(folder.iterdir()):
        if child.name.startswith("."):
            continue
        if child.is_dir():
            yield from _in_folder(child, depth + 1)
        elif child.suffix == ".zip":
            yield read_zip(child)
        elif child.suffix in DATA_SUFFIXES and _data_kind(child) == SECURITY_COPILOT:
            yield _single(child, SECURITY_COPILOT)


def _marked(folder: Path) -> Target | None:
    """The package a folder is, by the file at its root that says which, or None."""
    for marker, kind in ((APP_MANIFEST, APP_PACKAGE), (STORE_MANIFEST, STORE_PACKAGE)):
        if (folder / marker).is_file():
            return Target(kind, read_folder(folder))
    if (folder / SKILL_FILE).is_file():
        return Target(SKILL, read_folder(folder))
    return None


def _file(path: Path) -> Target:
    if path.suffix == ".zip":
        return read_zip(path)
    if path.name in (APP_MANIFEST, STORE_MANIFEST, SKILL_FILE):
        marked = _marked(path.parent)
        if marked is not None:
            return marked
    kind = _data_kind(path) if path.suffix in DATA_SUFFIXES else UNKNOWN
    return _single(path, kind)


def _single(path: Path, kind: str) -> Target:
    bundle = Bundle(str(path.parent))
    bundle.files[path.name] = _read(path)
    return Target(kind, bundle, path.name)


def _data_kind(path: Path) -> str:
    """What a JSON or YAML file is, by its keys: UNKNOWN when it cannot be read."""
    try:
        document = load(path.name, _read(path).decode("utf-8-sig"))
    except (InputError, UnicodeDecodeError):
        return UNKNOWN
    return kind_of(document)


def kind_of(document: Any) -> str:
    """What a document is, by its keys."""
    if not isinstance(document, dict):
        return UNKNOWN
    if "Descriptor" in document:
        return SECURITY_COPILOT
    if "manifestVersion" in document:
        return APP_MANIFEST_FILE
    if "schema_version" in document and "namespace" in document:
        return API_PLUGIN
    version = document.get("version")
    if isinstance(version, str) and version.startswith("v1.") and "name" in document:
        return DECLARATIVE_AGENT
    return UNKNOWN


def load(name: str, text: str) -> Any:
    """A JSON or YAML file's one document, by its name's suffix: an InputError saying what
    is wrong when it cannot be read."""
    if name.endswith(".json"):
        try:
            return json.loads(text)
        except ValueError as exc:
            raise InputError(f"it is not JSON: {exc}") from None
        except RecursionError:
            raise InputError("it is not JSON this reads: it is nested too deep") from None
    parsed = yaml_reader.parse(text)
    if len(parsed.documents) != 1:
        raise InputError("it does not hold one YAML document")
    return parsed.documents[0]


def read_folder(folder: Path) -> Bundle:
    """Every file under ``folder``, hidden ones too (a package should have none)."""
    bundle = Bundle(str(folder))
    for path in sorted(folder.rglob("*")):
        if not path.is_file():
            continue
        member = path.relative_to(folder).as_posix()
        size = path.stat().st_size
        if size > MAX_FILE:
            bundle.skipped[member] = size
        else:
            bundle.files[member] = path.read_bytes()
    return bundle


def read_zip(path: Path, content: bytes | None = None) -> Target:
    """A zip, as the package its root says it is: UNKNOWN when its root says nothing.
    ``content`` is its bytes when they have been read already."""
    size = _size(path) if content is None else len(content)
    bundle = Bundle(str(path), zipped=True, size=size)
    unpacked = 0
    try:
        with zipfile.ZipFile(path if content is None else io.BytesIO(content)) as archive:
            for info in archive.infolist():
                if info.is_dir():
                    continue
                if info.file_size > MAX_FILE:
                    bundle.skipped[info.filename] = info.file_size
                    continue
                unpacked += info.file_size
                if unpacked > MAX_UNPACKED:
                    raise InputError(
                        f"{path} is too big to check",
                        hint=f"it unpacks to more than {MAX_UNPACKED // (1024 * 1024)} MB",
                    )
                bundle.files[info.filename] = archive.read(info)
    except _BAD_ZIP as exc:
        raise InputError(f"{path} cannot be read as a zip: {exc}") from None
    for marker, kind in (
        (APP_MANIFEST, APP_PACKAGE),
        (STORE_MANIFEST, STORE_PACKAGE),
        (SKILL_FILE, SKILL),
    ):
        if marker in bundle.files or marker in bundle.skipped:
            return Target(kind, bundle)
    return Target(UNKNOWN, bundle)


def read_member(path: Path, content: bytes, member: str) -> bytes | None:
    """One file from the zip at ``path``, whose bytes are ``content``, or None when the zip
    has no such file: an InputError when it is too big, or the zip cannot be read."""
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            info = archive.getinfo(member)
            if info.file_size > MAX_FILE:
                raise InputError(f"{path}: {member} is too big to read")
            return archive.read(info)
    except KeyError:
        return None
    except _BAD_ZIP as exc:
        raise InputError(f"{path} cannot be read as a zip: {exc}") from None


def _read(path: Path) -> bytes:
    if _size(path) > MAX_FILE:
        raise InputError(f"{path} is too big to check")
    return path.read_bytes()


def _size(path: Path) -> int:
    """A file's size: an InputError for one that cannot be read, such as a link to a file
    that has gone."""
    try:
        return path.stat().st_size
    except OSError as exc:
        raise InputError(f"cannot read {path}: {exc.strerror or exc}") from None


def depth(member: str) -> int:
    """How many folders deep a file is in its package: 0 at the root."""
    return len(PurePosixPath(member).parts) - 1


def hidden(member: str) -> bool:
    """Whether a file is hidden, or a macOS leftover: a name or folder starting with a
    dot, or ``__MACOSX``."""
    return any(part.startswith(".") or part == "__MACOSX" for part in member.split("/"))
