"""Agent skills (the Agent Skills standard, agentskills.io): the rules Microsoft 365 Copilot
documents for a skill folder, checked offline.

A skill is a folder with ``SKILL.md`` at its root: YAML front matter with ``name`` (1 to 64
lower-case letters, digits and single hyphens, the folder's own name) and ``description`` (1
to 1,024 characters), then the instructions, under 20,000 characters. Its other files are
of the types Microsoft lists, at most three folders deep, at most 25 MB each. An agent has at
most 8 skills and 350 files across them; an Agent Builder upload is a zip of at most 50 MB
with ``SKILL.md`` at its root. Sources: "Skills in declarative agents"
(learn.microsoft.com/en-us/plugins/declarative-agent-skills, updated 2026-11-19) and the
Agent Skills specification (agentskills.io/specification), both read on 2026-12-20.

Agent Builder was seen to refuse a script outside ``scripts/`` (31 October 2026); Microsoft
does not document it, so it is a WARN.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

from libre_devops_helpers.core import yaml_reader
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.microsoft.copilot import packages
from libre_devops_helpers.microsoft.copilot.findings import FileReport, Report
from libre_devops_helpers.microsoft.copilot.packages import Bundle

MAX_SKILLS = 8
MAX_FILES = 350
MAX_DEPTH = 3
MAX_INSTRUCTIONS = 20_000
MAX_FILE_BYTES = 25 * 1024 * 1024
MAX_UPLOAD_BYTES = 50 * 1024 * 1024
MAX_NAME = 64
MAX_DESCRIPTION = 1024
MAX_COMPATIBILITY = 500
NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
RESOURCES = frozenset(
    (
        ".json", ".xml", ".yaml", ".yml", ".ini", ".config", ".utf8", ".docx", ".doc",
        ".docm", ".pdf", ".txt", ".rtf", ".md", ".ppt", ".pptx", ".ppsm", ".xlsx", ".xls",
        ".xlsm", ".csv", ".tsv", ".html", ".htm", ".png", ".jpg", ".jpeg", ".gif", ".bmp",
        ".log",
    )
)  # fmt: skip
SCRIPTS = frozenset((".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".sh", ".bash"))
KEYS = ("name", "description", "license", "compatibility", "metadata", "allowed-tools")


@dataclass(frozen=True)
class Skill:
    """A skill as read: its folder in its package, its ``name`` from the front matter, and
    how many files it has."""

    folder: str
    name: str
    files: int


def check(bundle: Bundle, folder: str, report: Report, *, named: str | None) -> Skill:
    """Check the skill in ``folder`` of ``bundle`` (empty for its root). ``named`` is the
    name its folder gives it, which its front matter's name must be; None for a zip, whose
    name is its own."""
    files = bundle.under(folder)
    where = f"{folder}/" if folder else ""
    skill_file = report.file(bundle.name(where + packages.SKILL_FILE))
    name = ""
    if packages.SKILL_FILE not in files:
        skill_file.fail([], "skill-file", f"a skill needs {packages.SKILL_FILE} at its root")
    else:
        name = _skill_md(files[packages.SKILL_FILE], skill_file, named)
    for member, data in files.items():
        _file_rules(member, len(data), report.file(bundle.name(where + member)))
    for member, size in bundle.skipped.items():
        if member.startswith(where):
            _file_rules(member[len(where) :], size, report.file(bundle.name(member)))
    return Skill(folder, name, len(files))


def check_upload(bundle: Bundle, report: Report) -> None:
    """Check a skill zip as Agent Builder takes one: the skill at its root, 50 MB at most."""
    check(bundle, "", report, named=None)
    if bundle.zipped and bundle.size > MAX_UPLOAD_BYTES:
        report.file(bundle.shown).fail(
            [], "skill-size", f"is {_megabytes(bundle.size)}; Agent Builder takes 50 MB at most"
        )


def check_agent_total(skills: list[Skill], file: FileReport) -> None:
    """The limits an agent's skills share: 8 skills, 350 files between them."""
    if len(skills) > MAX_SKILLS:
        file.fail(
            ["agent_skills"], "skill-count", f"has {len(skills)} skills; an agent has 8 at most"
        )
    total = sum(skill.files for skill in skills)
    if total > MAX_FILES:
        file.fail(
            ["agent_skills"],
            "skill-files",
            f"its skills hold {total} files between them; an agent's hold 350 at most",
        )


def front_matter(text: str) -> dict[str, Any]:
    """The YAML front matter of a ``SKILL.md``: an InputError saying what is wrong when it
    has none, or it cannot be read."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        raise InputError("it does not start with YAML front matter between --- lines")
    for number, line in enumerate(lines[1:], start=1):
        if line.strip() == "---":
            parsed = yaml_reader.parse("\n".join(lines[1:number]) or "{}")
            document = parsed.documents[0] if parsed.documents else None
            if not isinstance(document, dict):
                raise InputError("its front matter is not a map of keys")
            return document
    raise InputError("its front matter has no closing --- line")


def _skill_md(data: bytes, file: FileReport, named: str | None) -> str:
    try:
        text = data.decode("utf-8-sig")
        matter = front_matter(text)
    except (UnicodeDecodeError, InputError) as exc:
        reason = "it is not UTF-8 text" if isinstance(exc, UnicodeDecodeError) else str(exc)
        file.fail([], "skill-front-matter", reason)
        return ""
    if len(text) > MAX_INSTRUCTIONS:
        file.fail([], "skill-size", f"has {len(text):,} characters; SKILL.md is under 20,000")
    name = _name(matter, file, named)
    _description(matter, file)
    _optional(matter, file)
    return name


def _name(matter: dict[str, Any], file: FileReport, named: str | None) -> str:
    name = matter.get("name")
    if not isinstance(name, str) or not name:
        file.fail(["name"], "skill-name", "the front matter needs a name")
        return ""
    if len(name) > MAX_NAME or not NAME.fullmatch(name):
        file.fail(
            ["name"],
            "skill-name",
            f"{name!r} is not 1 to 64 lower-case letters, digits and single hyphens, with no "
            "hyphen at either end",
        )
    if named is not None and name != named:
        file.fail(["name"], "skill-name", f"is {name!r}, and its folder is {named!r}: they match")
    return name


def _description(matter: dict[str, Any], file: FileReport) -> None:
    description = matter.get("description")
    if not isinstance(description, str) or not description.strip():
        file.fail(["description"], "skill-description", "the front matter needs a description")
    elif len(description) > MAX_DESCRIPTION:
        file.fail(
            ["description"],
            "skill-description",
            f"has {len(description):,} characters; a description has 1,024 at most",
        )


def _optional(matter: dict[str, Any], file: FileReport) -> None:
    for key in matter:
        if key not in KEYS:
            file.warn(
                [key], "skill-front-matter", f"{key} is not a key the Agent Skills standard has"
            )
    compatibility = matter.get("compatibility")
    if isinstance(compatibility, str) and len(compatibility) > MAX_COMPATIBILITY:
        file.fail(
            ["compatibility"], "skill-front-matter", "has more than the 500 characters it may"
        )
    metadata = matter.get("metadata")
    if metadata is not None and not (
        isinstance(metadata, dict) and all(isinstance(value, str) for value in metadata.values())
    ):
        file.fail(["metadata"], "skill-front-matter", "metadata is a map of text values")


def _file_rules(member: str, size: int, file: FileReport) -> None:
    """The rules for one file of a skill, by its path in the skill folder."""
    suffix = PurePosixPath(member).suffix.lower()
    if packages.hidden(member):
        file.warn([], "skill-file-type", "a hidden file has no place in a skill")
    elif suffix in SCRIPTS:
        if not member.startswith("scripts/"):
            file.warn(
                [],
                "skill-scripts",
                "a script outside scripts/: Agent Builder has refused these as reference files",
            )
    elif suffix not in RESOURCES:
        file.fail(
            [], "skill-file-type", f"{suffix or 'no suffix'} is not a file type a skill takes"
        )
    if packages.depth(member) > MAX_DEPTH:
        file.fail([], "skill-depth", "is more than three folders deep in its skill")
    if size > MAX_FILE_BYTES:
        file.fail([], "skill-size", f"is {_megabytes(size)}; a skill's file is 25 MB at most")


def _megabytes(size: int) -> str:
    return f"{size / (1024 * 1024):.1f} MB"
