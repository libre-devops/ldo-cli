"""The gaps a module leaves on purpose: its ``.schema-coverage.yaml``, which lists each
argument or block it does not expose, with the reason.

    exclusions:
      - path: aws_lb.access_logs.prefix
        reason: The bucket's own policy decides the prefix.

A ``path`` is the resource type, then the argument or block, with nested blocks separated
by dots. It names no resource, so two resources of one type share their exclusions.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from libre_devops_helpers.core import fields, yaml_reader
from libre_devops_helpers.core.errors import InputError

FILE = ".schema-coverage.yaml"
_HINT = "write each as a path (the resource type, then the argument or block) and a reason"


def read_exclusions(folder: Path) -> dict[str, str]:
    """The reason for each path ``folder`` excludes, by the path: empty when it has no file,
    or a file that lists none. An InputError when the file cannot be read as YAML, or an
    entry has no path or no reason."""
    path = folder / FILE
    try:
        text = path.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        return {}
    except (OSError, UnicodeDecodeError) as exc:
        raise InputError(f"cannot read {path}: {exc}") from None
    entries = fields.mapping(_document(path, text)).get("exclusions") or []
    if not isinstance(entries, list):
        raise InputError(f"{path}: exclusions is not a list", hint=_HINT)
    found: dict[str, str] = {}
    for entry in entries:
        name, reason = _entry(path, entry)
        found[name] = reason
    return found


def _document(path: Path, text: str) -> Any:
    """The first document in ``text``: None when it holds nothing but comments."""
    try:
        return yaml_reader.parse(text).documents[0]
    except yaml_reader.NotYamlError as exc:
        raise InputError(f"{path}: {exc}", hint=exc.hint or _HINT) from None
    except InputError:  # empty, or comments alone
        return None


def _entry(path: Path, entry: object) -> tuple[str, str]:
    given = fields.mapping(entry)
    name, reason = given.get("path"), given.get("reason")
    if not isinstance(name, str) or not name or not isinstance(reason, str) or not reason.strip():
        written = json.dumps(entry, default=str)
        raise InputError(
            f"{path}: every exclusion needs a path and a reason: {written}", hint=_HINT
        )
    return name, reason
