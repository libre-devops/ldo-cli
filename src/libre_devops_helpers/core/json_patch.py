"""JSON Patch (RFC 6902): a list of changes to a JSON document, each an ``op`` (``add``,
``remove``, ``replace``, ``move``, ``copy`` or ``test``) at a ``path`` written as a JSON
Pointer (RFC 6901), applied in order, all or nothing.

Public API::

    from libre_devops_helpers.core import json_patch

    changed = json_patch.apply(document, [{"op": "add", "path": "/tags/-", "value": "x"}])

The cases it must meet, with LibreDevOpsHelpers' Invoke-LdoJsonPatch, are
``tests/fakes/shared/json-patch.json``.
"""

from __future__ import annotations

import copy
import re
from typing import Any

from libre_devops_helpers.core.errors import InputError

_OPS = ("add", "remove", "replace", "move", "copy", "test")
_HINT = 'a JSON Patch is a list of changes such as {"op": "add", "path": "/a", "value": 1}'


def apply(document: Any, patch: Any) -> Any:
    """``document`` with every change in ``patch`` made, in order, as a new document:
    ``document`` itself is left as it was. Raises ``InputError`` naming the first change
    that cannot be made (counting from 1), and why."""
    if not isinstance(patch, list):
        raise InputError("cannot apply the patch: it is not a list of changes", hint=_HINT)
    changed = copy.deepcopy(document)
    for number, change in enumerate(patch, start=1):
        changed = _Change(change, number).made(changed)
    return changed


class _Change:
    """One change of a patch, checked, to be made to a document."""

    def __init__(self, change: Any, number: int) -> None:
        self._number = number
        if not isinstance(change, dict):
            raise self._refuse("it is not a map")
        op = change.get("op")
        if op not in _OPS:
            raise self._refuse(f"its op is not one of {', '.join(_OPS)}")
        self.op: str = op
        self.path = self._pointer(change, "path")
        self.source = self._pointer(change, "from") if op in ("move", "copy") else []
        if op in ("add", "replace", "test") and "value" not in change:
            raise self._refuse(f"{op} needs a value")
        self.value = change.get("value")

    def made(self, document: Any) -> Any:
        """``document`` with this change made: changed in place where it can be."""
        if self.op == "test":
            if not _equal(self._get(document, self.path), self.value):
                raise self._refuse(f"{_written(self.path)} does not hold the value tested")
            return document
        if self.op == "remove":
            return self._remove(document, self.path)
        if self.op == "replace":
            return self._replace(document, self.path, self.value)
        if self.op == "add":
            return self._add(document, self.path, self.value)
        value = copy.deepcopy(self._get(document, self.source))
        if self.op == "move":
            if self.path[: len(self.source)] == self.source and self.path != self.source:
                raise self._refuse(f"it moves {_written(self.source)} into itself")
            document = self._remove(document, self.source)
        return self._add(document, self.path, value)

    # Reading the change --------------------------------------------------------------------

    def _pointer(self, change: dict[str, Any], key: str) -> list[str]:
        written = change.get(key)
        if not isinstance(written, str):
            raise self._refuse(f"it has no {key}, a JSON Pointer such as /a/0")
        if written and not written.startswith("/"):
            raise self._refuse(f"its {key} {written} is not a JSON Pointer: it must start with /")
        if re.search(r"~(?![01])", written):
            raise self._refuse(f"its {key} {written} has a ~ that is not ~0 or ~1")
        return [part.replace("~1", "/").replace("~0", "~") for part in written.split("/")[1:]]

    def _refuse(self, why: str) -> InputError:
        return InputError(f"cannot apply change {self._number} of the patch: {why}", hint=_HINT)

    # Making it -----------------------------------------------------------------------------

    def _get(self, document: Any, path: list[str]) -> Any:
        node = document
        for depth, part in enumerate(path):
            node = self._step(node, part, path[: depth + 1])
        return node

    def _step(self, node: Any, part: str, path: list[str]) -> Any:
        if isinstance(node, dict) and part in node:
            return node[part]
        if isinstance(node, list):
            index = self._index(node, part, path, adding=False)
            return node[index]
        raise self._refuse(f"{_written(path)} names nothing in the document")

    def _index(self, items: list[Any], part: str, path: list[str], *, adding: bool) -> int:
        """The item ``part`` names in a list: ``-`` (when adding) is after the last."""
        if adding and part == "-":
            return len(items)
        last = len(items) if adding else len(items) - 1
        if not re.fullmatch(r"0|[1-9][0-9]*", part) or int(part) > last:
            raise self._refuse(f"{_written(path)} names no item of the list there")
        return int(part)

    def _add(self, document: Any, path: list[str], value: Any) -> Any:
        if not path:
            return value
        parent = self._get(document, path[:-1])
        if isinstance(parent, dict):
            parent[path[-1]] = value
        elif isinstance(parent, list):
            parent.insert(self._index(parent, path[-1], path, adding=True), value)
        else:
            raise self._refuse(f"{_written(path[:-1])} is not a map or a list")
        return document

    def _replace(self, document: Any, path: list[str], value: Any) -> Any:
        if not path:
            return value
        parent = self._get(document, path[:-1])
        if isinstance(parent, dict) and path[-1] in parent:
            parent[path[-1]] = value
        elif isinstance(parent, list):
            parent[self._index(parent, path[-1], path, adding=False)] = value
        else:
            raise self._refuse(f"{_written(path)} names nothing in the document")
        return document

    def _remove(self, document: Any, path: list[str]) -> Any:
        if not path:
            raise self._refuse("it removes the document itself")
        parent = self._get(document, path[:-1])
        if isinstance(parent, dict) and path[-1] in parent:
            del parent[path[-1]]
        elif isinstance(parent, list):
            del parent[self._index(parent, path[-1], path, adding=False)]
        else:
            raise self._refuse(f"{_written(path)} names nothing in the document")
        return document


def _written(path: list[str]) -> str:
    """A path as a JSON Pointer writes it; the document itself is ``the document``."""
    if not path:
        return "the document"
    return "".join("/" + part.replace("~", "~0").replace("/", "~1") for part in path)


def _equal(first: Any, second: Any) -> bool:
    """JSON's equality: true is not 1, 1 is 1.0, and a map's keys in any order."""
    if isinstance(first, bool) or isinstance(second, bool):
        return isinstance(first, bool) and isinstance(second, bool) and first == second
    numbers = (int, float)
    if isinstance(first, numbers) and isinstance(second, numbers):
        return bool(first == second)
    if isinstance(first, list) and isinstance(second, list):
        return len(first) == len(second) and all(
            _equal(a, b) for a, b in zip(first, second, strict=True)
        )
    if isinstance(first, dict) and isinstance(second, dict):
        return first.keys() == second.keys() and all(_equal(first[k], second[k]) for k in first)
    return type(first) is type(second) and first == second
