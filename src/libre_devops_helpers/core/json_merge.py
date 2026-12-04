"""Merging JSON documents: a deep merge, or a merge patch (RFC 7396, which replaced RFC 7386
with the same rules).

The documents apply left to right, the first being the base. A deep merge, the default, has
later documents win: an object meeting an object merges key by key, all the way down, and
anything else is replaced: a list whole (unless ``Lists`` says otherwise), a value of another
type, and null, which sets null. A merge patch is the RFC's algorithm exactly: null deletes a
key, lists are always replaced, and a patch that is not an object replaces the document.

Either way keys are case-sensitive, as JSON's are; the base's keys keep their order and new
keys follow in the order they come. Numbers are equal by value (``1`` and ``1.0``), and true
is never 1. ``strict`` refuses a key a later document adds that the document so far has not
got, or deletes when it is not there: a misspelt key in an overlay otherwise adds itself
quietly, and the override it meant never happens.

Every change is a ``Change``: where (a path, as ``core.field_paths`` writes it), what
(``added``, ``changed`` or ``removed``), from what, to what, and which document made it.

The cases in the tests' ``fakes/shared/merge.json`` are the contract this and
LibreDevOpsHelpers' ``Merge-LdoJson`` both meet.

Public API::

    from libre_devops_helpers.core.json_merge import Lists, merge

    merged = merge([base, prod], lists=Lists.parse("by-key=name"), strict=True)
    merged.document
    for change in merged.changes:
        print(change.path, change.kind, change.before, change.after, change.document)
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.core.field_paths import key_path

LIST_MODES = ("replace", "append", "unique", "by-key")
# The field by-key matches on: a plain name, as a path writes one.
_FIELD = re.compile(r"[^\s.\[\]\"'=]+")


@dataclass(frozen=True)
class Lists:
    """What a deep merge does when a list meets a list: ``replace`` it (the default),
    ``append`` the later list's items, add only the ``unique`` ones (by value), or merge
    items ``by-key``: an object whose ``key`` field matches one already there merges into
    it, and any other item is added at the end."""

    mode: str = "replace"
    key: str | None = None

    def __post_init__(self) -> None:
        if self.mode not in LIST_MODES or (self.mode == "by-key") != (self.key is not None):
            raise ValueError(f"no list mode {self.mode!r} with key {self.key!r}: see Lists.parse")

    @classmethod
    def parse(cls, text: str) -> Lists:
        """``replace``, ``append``, ``unique`` or ``by-key=FIELD``, as typed."""
        mode, _, key = text.partition("=")
        if mode == "by-key" and _FIELD.fullmatch(key):
            return cls("by-key", key)
        if mode in LIST_MODES and mode != "by-key" and not key:
            return cls(mode)
        raise InputError(
            f"cannot merge lists by {text!r}",
            hint="use replace, append, unique, or by-key=FIELD (such as by-key=name)",
        )


@dataclass(frozen=True)
class Change:
    """One thing a document changed: ``kind`` is ``added`` (``before`` is None),
    ``changed``, or ``removed`` (``after`` is None). ``document`` counts from 1, the base."""

    path: str
    kind: str
    before: Any
    after: Any
    document: int


@dataclass(frozen=True)
class Merged:
    """The merged document, and every change each document after the base made to it."""

    document: Any
    changes: list[Change] = field(default_factory=list)


class StrictMergeError(InputError):
    """Keys a later document adds, or deletes, that the document so far has not got.
    ``unknown`` lists them, as ``Change`` values."""

    def __init__(self, unknown: list[Change]) -> None:
        paths = ", ".join(f"{change.path} (document {change.document})" for change in unknown)
        super().__init__(
            f"{len(unknown)} key(s) the documents before had not got: {paths}",
            hint="check them for spelling, or merge without strict to let them in",
        )
        self.unknown = unknown


def merge(
    documents: Sequence[Any],
    *,
    patch: bool = False,
    lists: Lists | None = None,
    strict: bool = False,
) -> Merged:
    """``documents`` merged left to right, deeply or (``patch``) as RFC 7396 says.

    Raises ``StrictMergeError`` under ``strict`` for a key nothing before had, and an
    ``InputError`` for no documents, or lists given a mode alongside ``patch``.
    """
    if not documents:
        raise InputError("there is nothing to merge")
    lists = lists or Lists()
    if patch and lists.mode != "replace":
        raise InputError(
            f"a merge patch always replaces lists, so lists cannot be merged by {lists.mode}",
            hint="leave the list mode out, or use a deep merge",
        )
    merger = _Merger(lists)
    result = documents[0]
    for number, document in enumerate(documents[1:], start=2):
        merger.document = number
        result = merger.patch(result, document, "") if patch else merger.deep(result, document, "")
    if strict and merger.unknown:
        raise StrictMergeError(merger.unknown)
    return Merged(result, merger.changes)


def same(left: Any, right: Any) -> bool:
    """Whether two JSON values are equal as JSON sees it: numbers by value, true never 1,
    objects whatever their key order."""
    if _kind(left) != _kind(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(same(left[k], right[k]) for k in left)
    if isinstance(left, list):
        return len(left) == len(right) and all(map(same, left, right))
    return bool(left == right)


class _Merger:
    """One merge's state: the document being applied, and what it changed."""

    def __init__(self, lists: Lists) -> None:
        self.lists = lists
        self.document = 1
        self.changes: list[Change] = []
        self.unknown: list[Change] = []

    def deep(self, target: Any, value: Any, path: str) -> Any:
        """``value`` merged into ``target``: objects key by key, anything else replaced."""
        if isinstance(target, dict) and isinstance(value, dict):
            result = dict(target)
            for key, item in value.items():
                where = key_path(path, key)
                if key in result:
                    result[key] = self.deep(result[key], item, where)
                else:
                    self._added(where, item)
                    result[key] = item
            return result
        if isinstance(target, list) and isinstance(value, list) and self.lists.mode != "replace":
            return self._lists(target, value, path)
        return self._replaced(target, value, path)

    def patch(self, target: Any, value: Any, path: str) -> Any:
        """``value`` applied to ``target`` as a merge patch (RFC 7396, section 2)."""
        if not isinstance(value, dict):
            return self._replaced(target, value, path)
        if not isinstance(target, dict):
            return self._replaced(target, _without_nulls(value), path)
        result = dict(target)
        for key, item in value.items():
            where = key_path(path, key)
            if item is None:
                self._removed(result, key, where)
            elif key in result:
                result[key] = self.patch(result[key], item, where)
            else:
                result[key] = _without_nulls(item)
                self._added(where, result[key])
        return result

    def _lists(self, target: list[Any], value: list[Any], path: str) -> list[Any]:
        if self.lists.mode == "append":
            result = [*target, *value]
        elif self.lists.mode == "unique":
            result = list(target)
            for item in value:
                if not any(same(item, kept) for kept in result):
                    result.append(item)
        else:
            return self._by_key(target, value, path)
        if len(result) != len(target):
            self._record(path, "changed", target, result)
        return result

    def _by_key(self, target: list[Any], value: list[Any], path: str) -> list[Any]:
        result = list(target)
        for item in value:
            position = self._match(result, item)
            if position is None:
                self._record(f"{path}[{len(result)}]", "added", None, item)
                result.append(item)
            else:
                result[position] = self.deep(result[position], item, f"{path}[{position}]")
        return result

    def _match(self, items: list[Any], item: Any) -> int | None:
        """Where an object with the same key field as ``item`` is in ``items``, if anywhere."""
        key = self.lists.key
        if not isinstance(item, dict) or key not in item:
            return None
        for position, existing in enumerate(items):
            if isinstance(existing, dict) and key in existing and same(existing[key], item[key]):
                return position
        return None

    def _replaced(self, target: Any, value: Any, path: str) -> Any:
        # An equal value (1.0 for 1) changes nothing, so the document keeps its own spelling.
        if same(target, value):
            return target
        self._record(path, "changed", target, value)
        return value

    def _added(self, path: str, value: Any) -> None:
        change = self._record(path, "added", None, value)
        self.unknown.append(change)

    def _removed(self, target: dict[str, Any], key: str, path: str) -> None:
        if key in target:
            self._record(path, "removed", target.pop(key), None)
        else:
            self.unknown.append(Change(path, "removed", None, None, self.document))

    def _record(self, path: str, kind: str, before: Any, after: Any) -> Change:
        change = Change(path or ".", kind, before, after, self.document)
        self.changes.append(change)
        return change


def _without_nulls(value: Any) -> Any:
    """What a merge patch makes of ``value`` where there was nothing: an object loses its
    null members, however deep (RFC 7396 applies it to an empty object)."""
    if isinstance(value, dict):
        return {key: _without_nulls(item) for key, item in value.items() if item is not None}
    return value


def _kind(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int | float):
        return "number"
    if isinstance(value, str):
        return "string"
    return "array" if isinstance(value, list) else "object"
