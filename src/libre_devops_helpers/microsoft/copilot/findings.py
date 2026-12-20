"""What a check of a Copilot agent finds: one line each, FAIL, WARN or INFO, with the file and
the place in it.

A FAIL is something the platform refuses, or a rule the package breaks; a WARN is something
that works but a reviewer or a store would object to; an INFO says what was found and how it
was read (which schema version, which spelling of a key Microsoft writes two ways).
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field

FAIL = "FAIL"
WARN = "WARN"
INFO = "INFO"
LEVELS = (FAIL, WARN, INFO)


@dataclass(frozen=True)
class Finding:
    """One thing found: its ``level`` (FAIL, WARN or INFO), the ``file`` it is in (a path,
    or ``archive.zip!member`` for a file inside a zip), the ``path`` to the value in that
    file (``$.copilotAgents.declarativeAgents[0].file``, or empty for the file as a whole),
    the ``rule`` it comes from (a short name such as ``schema`` or ``skill-name``) and what
    it says."""

    level: str
    file: str
    path: str
    rule: str
    message: str

    @property
    def failed(self) -> bool:
        """Whether this is a FAIL."""
        return self.level == FAIL


def failed(findings: Sequence[Finding]) -> bool:
    """Whether any of ``findings`` is a FAIL."""
    return any(finding.failed for finding in findings)


Path = Sequence[str | int]
_PLAIN = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")


def json_path(path: Path) -> str:
    """The keys and item numbers from a document's top to a value, written as a JSON path:
    ``$.copilotAgents.declarativeAgents[0].file``, and a key that is not a plain name in
    brackets, ``$['@odata.type']``."""
    written = "$"
    for step in path:
        if isinstance(step, int):
            written += f"[{step}]"
        elif _PLAIN.fullmatch(step):
            written += f".{step}"
        else:
            quoted = step.replace("\\", "\\\\").replace("'", "\\'")
            written += f"['{quoted}']"
    return written


@dataclass
class Report:
    """Findings, gathered one file at a time."""

    findings: list[Finding] = field(default_factory=list)

    def file(self, name: str) -> FileReport:
        """A place to note findings in the file ``name``."""
        return FileReport(self, name)


@dataclass(frozen=True)
class FileReport:
    """Findings in one file, each at a path in it (an empty path for the file whole)."""

    report: Report
    name: str

    def fail(self, path: Path, rule: str, message: str) -> None:
        """Note a FAIL at ``path``."""
        self.note(FAIL, path, rule, message)

    def warn(self, path: Path, rule: str, message: str) -> None:
        """Note a WARN at ``path``."""
        self.note(WARN, path, rule, message)

    def info(self, path: Path, rule: str, message: str) -> None:
        """Note an INFO at ``path``."""
        self.note(INFO, path, rule, message)

    def note(self, level: str, path: Path, rule: str, message: str) -> None:
        """Note a finding of ``level`` at ``path``."""
        where = json_path(path) if path else ""
        self.report.findings.append(Finding(level, self.name, where, rule, message))
