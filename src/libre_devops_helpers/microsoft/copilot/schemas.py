"""Microsoft's schemas for Microsoft 365 Copilot app packages, shipped with the package.

The app manifest (``manifest.json``, 1.19 to 1.31), the declarative agent (1.6 to 1.9) and
the API plugin (2.1 to 2.4), as Microsoft publishes them at developer.microsoft.com,
downloaded by scripts/copilot_schemas.py into ``schemas/`` with ``index.json`` saying where
from, when, and each file's SHA-256. Nothing is fetched at run time.

They declare JSON Schema draft 4 but use ``const`` and ``propertyNames``, which came later:
a draft 4 validator lets a wrong ``version``, an unknown capability and a misspelt key
through. ``core.json_schema`` reads them as draft 7, which checks both.

Public API::

    from libre_devops_helpers.microsoft.copilot import schemas

    schema = schemas.schema(schemas.DECLARATIVE_AGENT, "1.9")
    schemas.versions(schemas.APP_MANIFEST)   # ("1.19", ..., "1.31")
"""

from __future__ import annotations

import json
from functools import cache
from pathlib import Path
from typing import Any

from libre_devops_helpers.core.json_schema import Schema

APP_MANIFEST = "app-manifest"
DECLARATIVE_AGENT = "declarative-agent"
API_PLUGIN = "api-plugin"
KINDS = (APP_MANIFEST, DECLARATIVE_AGENT, API_PLUGIN)
# What each kind is called in a message.
NAMES = {
    APP_MANIFEST: "app manifest",
    DECLARATIVE_AGENT: "declarative agent",
    API_PLUGIN: "API plugin",
}
FOLDER = Path(__file__).parent / "schemas"
INDEX = "index.json"


def file_name(kind: str, version: str) -> str:
    """The name of the file that holds ``kind``'s schema at ``version``."""
    return f"{kind}-{version}.json"


@cache
def _index() -> tuple[dict[str, str], ...]:
    document = json.loads((FOLDER / INDEX).read_text("utf-8"))
    return tuple(dict(entry) for entry in document["schemas"])


def entries(kind: str) -> list[dict[str, str]]:
    """What the index records of each of ``kind``'s schemas, oldest first: version, file,
    URL, the day it was read and its SHA-256."""
    found = [entry for entry in _index() if entry["kind"] == kind]
    return sorted(found, key=lambda entry: _order(entry["version"]))


def versions(kind: str) -> tuple[str, ...]:
    """The versions of ``kind`` shipped, oldest first, as ``1.9`` (with no ``v``)."""
    return tuple(entry["version"] for entry in entries(kind))


def latest(kind: str) -> str:
    """The newest version of ``kind`` shipped."""
    return versions(kind)[-1]


def url(kind: str, version: str) -> str:
    """Where Microsoft publishes ``kind``'s schema at ``version``."""
    for entry in entries(kind):
        if entry["version"] == version:
            return entry["url"]
    raise ValueError(f"no {kind} schema {version} is shipped")


@cache
def schema(kind: str, version: str) -> Schema:
    """``kind``'s schema at ``version``, read once: a ValueError for one not shipped."""
    if version not in versions(kind):
        raise ValueError(f"no {kind} schema {version} is shipped")
    text = (FOLDER / file_name(kind, version)).read_text("utf-8-sig")
    document: Any = json.loads(text)
    return Schema(document, f"{NAMES[kind]} {version}")


def _order(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))
