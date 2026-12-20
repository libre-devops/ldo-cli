"""JSON Schema, checked with nothing installed: what a document breaks of a schema, each
problem with the path to the value at fault and a message a person can act on.

It checks the keywords of draft 7, and those later drafts share with it: ``type``,
``enum``, ``const``, ``required``, ``properties``, ``patternProperties``,
``additionalProperties``, ``items`` (one schema for every item), ``minItems``,
``maxItems``, ``uniqueItems``, ``minLength``, ``maxLength``, ``pattern``, ``minimum``,
``maximum``, ``exclusiveMinimum``, ``exclusiveMaximum``, ``multipleOf`` (a whole number),
``minProperties``, ``maxProperties``, ``propertyNames``, ``dependencies`` (key names or a
schema), ``allOf``, ``anyOf``, ``oneOf``, ``not``, ``if``, ``then``, ``else``, ``$ref``
within the schema (``$defs`` or ``definitions``), and ``deprecated``, a warning. A ``$ref``
sits beside its siblings, as in later drafts.

A schema that uses what it cannot check is refused, naming the keyword and where it is,
rather than half checked: a ``$ref`` to another file or a URL (nothing is fetched), and
``unevaluatedProperties``, ``prefixItems``, ``contains``, ``dependentRequired`` and the
like. Annotations (``title``, ``description``, ``default``, ``format`` ...) and keywords
it does not know are passed over, as the specification says, and so is ``additionalItems``
beside an ``items`` that is not a list, where it has no effect. A refusal names the place
in the schema where the keyword is written, even when a ``$ref`` led there.

A schema that says it is draft 4 is read as draft 7 all the same. Microsoft's Copilot
schemas say draft 4 and use ``const`` and ``propertyNames``, which draft 4 does not have, so
a draft 4 reader would let a misspelt key through.

A ``pattern`` is a regular expression as JSON Schema writes them, ECMA 262's: ``\\d`` is 0
to 9 only, and ``$`` is the end of the text.

A value that is none of those an ``enum`` lists names them, text listed in several cases
(``None`` and ``none``) once, and the one meant when one is close.

Where a value may take several forms (``anyOf``, ``oneOf``), a problem names what is wrong
with the form that fits it best, rather than every form's: the form for its type, then the
form whose fixed keys (one with a ``const`` or an ``enum``, such as a ``type`` key naming
the kind of thing) its own keys match, then the form with fewest problems. Forms that only
name keys that are required read as "needs one of".

Public API::

    from libre_devops_helpers.core import json_schema

    schema = json_schema.Schema.from_text(text, "custom-detection.schema.json")
    for problem in schema.check(document):
        print(problem.path, problem.severity, problem.rule, problem.message)

The cases it must meet, with LibreDevOpsHelpers' Test-LdoYaml, are
``tests/fakes/shared/json-schema.json``.
"""

from __future__ import annotations

import functools
import math
import re
import sys
import unicodedata
from dataclasses import dataclass, replace
from typing import Any
from urllib.parse import unquote

from libre_devops_helpers.core import field_paths, json_text, util, yaml_text
from libre_devops_helpers.core.errors import InputError

# What each keyword holds, for checking a schema before it is used.
_SCHEMAS = ("additionalProperties", "items", "not", "if", "then", "else", "propertyNames")
_SCHEMA_MAPS = ("properties", "patternProperties", "$defs", "definitions")
_SCHEMA_LISTS = ("allOf", "anyOf", "oneOf")
_COUNTS = ("minItems", "maxItems", "minLength", "maxLength", "minProperties", "maxProperties")
_LIMITS = ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum")
_FLAGS = ("uniqueItems", "deprecated")
_OTHERS = ("$ref", "type", "enum", "const", "required", "pattern", "multipleOf", "dependencies")
_CHECKED = frozenset(
    (*_SCHEMAS, *_SCHEMA_MAPS, *_SCHEMA_LISTS, *_COUNTS, *_LIMITS, *_FLAGS, *_OTHERS)
)
# Keywords that change what is valid, which this does not check.
_REFUSED = frozenset(
    {
        "unevaluatedProperties",
        "unevaluatedItems",
        "prefixItems",
        "additionalItems",
        "contains",
        "minContains",
        "maxContains",
        "dependentRequired",
        "dependentSchemas",
        "$dynamicRef",
        "$dynamicAnchor",
        "$recursiveRef",
        "$recursiveAnchor",
    }
)
_REFUSED_HINT = (
    "this checks draft 7's keywords, and those later drafts share with it; check the files "
    "with a tool that reads the whole of the schema's draft"
)

# The types, as a message names them.
_TYPES = {
    "string": "text",
    "integer": "a whole number",
    "number": "a number",
    "boolean": "true or false",
    "null": "null",
    "object": "a map",
    "array": "a list",
}

_LINE_SPACE = re.compile(r"[ \t\r\n]+")

# The keys and item numbers from the top of a document to a value.
_Path = tuple[str | int, ...]


@dataclass(frozen=True)
class Problem:
    """What a document breaks of a schema: the ``path`` to the value at fault (keys and
    item numbers), whether it is placed at the value's ``key`` (or at the map or list it
    is about) rather than the value, and how much it matters, by which rule, and why."""

    path: tuple[str | int, ...]
    key: bool
    severity: str
    rule: str
    message: str


class Schema:
    """A JSON Schema, checked once for what it uses, to check documents against."""

    def __init__(self, document: Any, name: str) -> None:
        self.name = name
        self.root = document
        written_id = document.get("$id") if isinstance(document, dict) else None
        self._id = written_id.rstrip("#") if isinstance(written_id, str) else ""
        self._patterns: dict[str, re.Pattern[str]] = {}
        self._walked: set[int] = set()
        self._walk(document, "#")

    @classmethod
    def from_text(cls, text: str, name: str) -> Schema:
        """The schema written in ``text`` as JSON, called ``name`` in messages."""
        try:
            documents = json_text.parse(text).documents
        except InputError as exc:
            raise InputError(f"cannot read the schema {name}: {exc}", hint=exc.hint) from exc
        if len(documents) != 1:
            raise InputError(f"cannot read the schema {name}: it holds more than one document")
        return cls(documents[0], name)

    def check(self, value: Any) -> list[Problem]:
        """Everything ``value`` breaks of the schema."""
        return _Checker(self).problems(self.root, value, ())

    def resolve(self, ref: str) -> Any:
        """The schema a ``$ref`` names, already known to be in this one."""
        return self._target(ref, "")

    def search(self, pattern: str, text: str) -> bool:
        """Whether ``pattern``, already read, matches somewhere in ``text``."""
        return self._patterns[pattern].search(text) is not None

    # Checking the schema -------------------------------------------------------------------

    def _refuse(self, what: str, pointer: str, hint: str | None = None) -> InputError:
        return InputError(f"cannot use the schema {self.name}: {what} ({pointer})", hint=hint)

    def _walk(self, node: Any, pointer: str) -> None:
        if isinstance(node, bool) or id(node) in self._walked:
            return
        if not isinstance(node, dict):
            raise self._refuse("not a schema (a map, or true or false)", pointer)
        self._walked.add(id(node))
        for keyword, value in node.items():
            where = f"{pointer}/{_escaped(keyword)}"
            if keyword == "additionalItems" and not isinstance(node.get("items"), list):
                continue  # it only applies after a list of items, so here it does nothing
            if keyword in _REFUSED:
                raise self._refuse(f"{keyword}, which this does not check", where, _REFUSED_HINT)
            if keyword in _CHECKED:
                self._keyword(keyword, value, where)

    def _keyword(self, keyword: str, value: Any, where: str) -> None:
        if keyword in _SCHEMAS:
            self._schema_keyword(keyword, value, where)
        elif keyword in _SCHEMA_MAPS:
            self._schema_map(keyword, value, where)
        elif keyword == "dependencies":
            self._dependencies(value, where)
        elif keyword in _SCHEMA_LISTS:
            if not isinstance(value, list) or not value:
                raise self._refuse(f"{keyword} that is not a list of schemas", where)
            for number, item in enumerate(value):
                self._walk(item, f"{where}/{number}")
        else:
            self._value_keyword(keyword, value, where)

    def _schema_keyword(self, keyword: str, value: Any, where: str) -> None:
        if keyword == "items" and isinstance(value, list):
            raise self._refuse(
                "items as a list (a tuple), which this does not check", where, _REFUSED_HINT
            )
        self._walk(value, where)

    def _schema_map(self, keyword: str, value: Any, where: str) -> None:
        if not isinstance(value, dict):
            raise self._refuse(f"{keyword} that is not a map of schemas", where)
        for name, item in value.items():
            if keyword == "patternProperties":
                self._pattern(name, where)
            self._walk(item, f"{where}/{_escaped(name)}")

    def _value_keyword(self, keyword: str, value: Any, where: str) -> None:
        if keyword in _COUNTS:
            if not _whole(value) or value < 0:
                raise self._refuse(f"{keyword} that is not a whole number of 0 or more", where)
        elif keyword in _LIMITS:
            self._limit(keyword, value, where)
        elif keyword in _FLAGS:
            if not isinstance(value, bool):
                raise self._refuse(f"{keyword} that is not true or false", where)
        else:
            self._other(keyword, value, where)

    def _limit(self, keyword: str, value: Any, where: str) -> None:
        if isinstance(value, bool) and keyword.startswith("exclusive"):
            raise self._refuse(
                f"{keyword} as true or false, draft 4's form, where this reads the number "
                "later drafts write",
                where,
            )
        if not _number(value):
            raise self._refuse(f"{keyword} that is not a number", where)

    def _other(self, keyword: str, value: Any, where: str) -> None:
        if keyword == "$ref":
            if not isinstance(value, str):
                raise self._refuse("a $ref that is not text", where)
            self._walk(self._target(value, where), self._pointer(value))
        elif keyword == "type":
            self._type(value, where)
        elif keyword == "enum" and not isinstance(value, list):
            raise self._refuse("an enum that is not a list", where)
        elif keyword == "required":
            if not isinstance(value, list) or not all(isinstance(name, str) for name in value):
                raise self._refuse("required that is not a list of key names", where)
        elif keyword == "pattern":
            if not isinstance(value, str):
                raise self._refuse("a pattern that is not text", where)
            self._pattern(value, where)
        elif keyword == "multipleOf" and (not _whole(value) or value < 1):
            raise self._refuse(
                "a multipleOf that is not a whole number above 0, which this does not check",
                where,
                _REFUSED_HINT,
            )

    def _dependencies(self, value: Any, where: str) -> None:
        """Each key's dependency: the names of the keys it needs, or a schema the map meets
        when it has the key."""
        if not isinstance(value, dict):
            raise self._refuse("dependencies that is not a map", where)
        for name, needs in value.items():
            at = f"{where}/{_escaped(name)}"
            if isinstance(needs, list):
                if not all(isinstance(item, str) for item in needs):
                    raise self._refuse("a dependency that is not a list of key names", at)
            else:
                self._walk(needs, at)

    def _type(self, value: Any, where: str) -> None:
        names = value if isinstance(value, list) else [value]
        if not names or not all(isinstance(name, str) and name in _TYPES for name in names):
            raise self._refuse(f"a type that is not one of {_choices(list(_TYPES), 'or')}", where)

    def _pattern(self, pattern: str, where: str) -> None:
        if pattern in self._patterns:
            return
        try:
            self._patterns[pattern] = re.compile(_python_pattern(pattern), re.ASCII)
        except re.error:
            raise self._refuse(
                f"the pattern {pattern}, which cannot be read as a regular expression here",
                where,
            ) from None

    def _pointer(self, ref: str) -> str:
        """Where a ``$ref`` in this schema points, as a pointer from its top: ``#/...``."""
        if self._id and (ref == self._id or ref.startswith(self._id + "#")):
            ref = ref[len(self._id) :] or "#"
        return unquote(ref)

    def _target(self, ref: str, where: str) -> Any:
        target = ref
        if self._id and (ref == self._id or ref.startswith(self._id + "#")):
            target = ref[len(self._id) :] or "#"
        if not target.startswith("#"):
            raise self._refuse(
                f"the reference {ref}, to another file or a URL, which is not read here",
                where,
                "copy what it names into this schema's $defs, and refer to it there",
            )
        if target != "#" and not target.startswith("#/"):
            raise self._refuse(
                f"the reference {ref}, by an anchor's name, which is not read", where
            )
        node = self.root
        for part in target[2:].split("/") if target != "#" else []:
            node = self._step(node, unquote(part).replace("~1", "/").replace("~0", "~"))
            if node is _NOTHING:
                raise self._refuse(f"the reference {ref}, which names nothing in the schema", where)
        return node

    @staticmethod
    def _step(node: Any, part: str) -> Any:
        if isinstance(node, dict):
            return node.get(part, _NOTHING)
        if isinstance(node, list) and re.fullmatch("[0-9]+", part) and int(part) < len(node):
            return node[int(part)]
        return _NOTHING


_NOTHING = object()


class _Checker:
    """One document checked against a schema."""

    def __init__(self, schema: Schema) -> None:
        self._schema = schema
        # A schema met again at the same place without reading further (a $ref, or an allOf,
        # that comes back to itself) would never end: it is passed the second time.
        self._active: set[tuple[int, _Path]] = set()

    def problems(self, node: Any, value: Any, path: _Path) -> list[Problem]:
        """What ``value``, at ``path``, breaks of ``node``."""
        if node is True:
            return []
        if node is False:
            return [_not_allowed(path)]
        marker = (id(node), path)
        if marker in self._active:
            return []
        self._active.add(marker)
        try:
            return self._node(node, value, path)
        finally:
            self._active.discard(marker)

    def _node(self, node: dict[str, Any], value: Any, path: _Path) -> list[Problem]:
        found: list[Problem] = []
        if node.get("deprecated") is True:
            found.append(_deprecated(node, path))
        if "$ref" in node:
            found += self.problems(self._schema.resolve(node["$ref"]), value, path)
        if not self._typed(node, value, path, found):
            return found
        self._values(node, value, path, found)
        if isinstance(value, dict):
            self._map(node, value, path, found)
        if isinstance(value, list):
            self._list(node, value, path, found)
        self._forms(node, value, path, found)
        return found

    def _typed(self, node: dict[str, Any], value: Any, path: _Path, found: list[Problem]) -> bool:
        wanted = node.get("type")
        if wanted is None:
            return True
        names = [wanted] if isinstance(wanted, str) else wanted
        if any(_admits(name, value) for name in names):
            return True
        found.append(_wrong_type(node, names, value, path))
        return False

    # Values ------------------------------------------------------------------------------

    def _values(self, node: dict[str, Any], value: Any, path: _Path, found: list[Problem]) -> None:
        if "enum" in node and not any(_same(value, choice) for choice in node["enum"]):
            found.append(_not_one_of(node, value, path))
        if "const" in node and not _same(value, node["const"]):
            message = f"should be {_shown(node['const'])}, but is {_what(value)}"
            found.append(_problem(path, "schema-const", message + _about(node)))
        if isinstance(value, str):
            self._text(node, value, path, found)
        if _number(value):
            found += _range(node, value, path)

    def _text(self, node: dict[str, Any], value: str, path: _Path, found: list[Problem]) -> None:
        length = len(value)
        if length < node.get("minLength", 0):
            least = node["minLength"]
            message = "is empty"
            if length:
                counted = _count(length, "character")
                message = f"{_shown(value)} has {counted}, fewer than the {least} it needs"
            found.append(_problem(path, "schema-length", message + _about(node)))
        if "maxLength" in node and length > node["maxLength"]:
            counted = _count(length, "character")
            message = f"has {counted}, more than the {node['maxLength']} it may have"
            found.append(_problem(path, "schema-length", message + _about(node)))
        if "pattern" in node and not self._schema.search(node["pattern"], value):
            message = f"{_shown(value)} does not match {node['pattern']}"
            found.append(_problem(path, "schema-pattern", message + _about(node)))

    # Maps and lists ----------------------------------------------------------------------

    def _map(
        self,
        node: dict[str, Any],
        value: dict[str, Any],
        path: _Path,
        found: list[Problem],
    ) -> None:
        properties = node.get("properties", {})
        for name in node.get("required", []):
            if name not in value:
                found.append(_missing(name, properties.get(name), path))
        for name, schema in properties.items():
            if name in value:
                found += self.problems(schema, value[name], (*path, name))
        unknown: set[str] = set()
        for key, item in value.items():
            others = self._other_key(node, key, item, path)
            unknown |= {key for problem in others if problem.rule == "schema-unknown-key"}
            found += others
        if "propertyNames" in node:
            for key in value:
                if key not in unknown:
                    found += self._key_name(node["propertyNames"], key, path)
        if "dependencies" in node:
            found += self._dependencies(node["dependencies"], value, path)
        found += _size(node, len(value), "key", "Properties", path)

    def _key_name(self, schema: Any, key: str, path: _Path) -> list[Problem]:
        """What a key's name breaks of ``propertyNames``: a key not among those it lists,
        when it lists them (as Microsoft's schemas do in place of additionalProperties), or
        else what the name breaks of it, placed at the key."""
        names = self._fixed(schema)
        if names is not None:
            if any(_same(key, name) for name in names):
                return []
            listed = [name for name in names if isinstance(name, str)]
            return [_unknown_key(key, listed, [], path)]
        return [replace(problem, key=True) for problem in self.problems(schema, key, (*path, key))]

    def _dependencies(
        self, dependencies: dict[str, Any], value: dict[str, Any], path: _Path
    ) -> list[Problem]:
        """What a map breaks of ``dependencies``: for each key it has, the keys that key
        needs, or the schema the map must then meet."""
        found: list[Problem] = []
        for name, needs in dependencies.items():
            if name not in value:
                continue
            if isinstance(needs, list):
                for other in needs:
                    if other not in value:
                        message = f"needs {other} beside it"
                        at = (*path, name)
                        found.append(_problem(at, "schema-dependencies", message, key=True))
            else:
                found += self.problems(needs, value, path)
        return found

    def _other_key(self, node: dict[str, Any], key: str, item: Any, path: _Path) -> list[Problem]:
        """What a key beyond those ``properties`` names breaks: of ``patternProperties``
        it matches, or else of ``additionalProperties``."""
        properties = node.get("properties", {})
        patterns = node.get("patternProperties", {})
        found: list[Problem] = []
        matched = False
        for pattern, schema in patterns.items():
            if self._schema.search(pattern, key):
                matched = True
                found += self.problems(schema, item, (*path, key))
        if key in properties or matched or "additionalProperties" not in node:
            return found
        if node["additionalProperties"] is False:
            return [_unknown_key(key, list(properties), list(patterns), path)]
        return self.problems(node["additionalProperties"], item, (*path, key))

    def _list(
        self,
        node: dict[str, Any],
        value: list[Any],
        path: _Path,
        found: list[Problem],
    ) -> None:
        found += _size(node, len(value), "item", "Items", path)
        if node.get("uniqueItems") is True:
            found += _repeats(value, path)
        if "items" in node:
            for number, item in enumerate(value):
                found += self.problems(node["items"], item, (*path, number))

    # Forms -------------------------------------------------------------------------------

    def _forms(self, node: dict[str, Any], value: Any, path: _Path, found: list[Problem]) -> None:
        for schema in node.get("allOf", []):
            found += self.problems(schema, value, path)
        if "anyOf" in node:
            found += self._any_of(node, value, path)
        if "oneOf" in node:
            found += self._one_of(node, value, path)
        if "not" in node and _passes(self.problems(node["not"], value, path)):
            found.append(_problem(path, "schema-not", "matches a form it must not" + _about(node)))
        if "if" in node:
            branch = "then" if _passes(self.problems(node["if"], value, path)) else "else"
            if branch in node:
                found += self.problems(node[branch], value, path)

    def _any_of(self, node: dict[str, Any], value: Any, path: _Path) -> list[Problem]:
        forms = _Forms(self, node["anyOf"], value, path)
        if any(forms.takes(number) for number in forms.numbers):
            return []
        return self._failed(node, forms, value, path, "schema-any-of")

    def _one_of(self, node: dict[str, Any], value: Any, path: _Path) -> list[Problem]:
        forms = _Forms(self, node["oneOf"], value, path)
        passing = [str(number + 1) for number in forms.numbers if forms.takes(number)]
        if len(passing) == 1:
            return []
        if not passing:
            return self._failed(node, forms, value, path, "schema-one-of")
        message = (
            f"matches forms {_choices(passing, 'and')} of those it may take, where it must "
            "match only one"
        )
        return [_problem(path, "schema-one-of", message + _about(node))]

    def _failed(
        self, node: dict[str, Any], forms: _Forms, value: Any, path: _Path, rule: str
    ) -> list[Problem]:
        """What to say of a value that takes none of the forms it may: which keys it needs,
        when that is all the forms say, else what is wrong with the form fitting it best."""
        needs = _needs(forms.forms)
        if needs:
            message = f"needs one of {_choices(needs, 'or')}"
            return [_problem(path, rule, message + _about(node), key=True)]
        types = [self._type_of(form) for form in forms.forms]
        fitting = [
            n
            for n, names in enumerate(types)
            if names is None or any(_admits(name, value) for name in names)
        ]
        if not fitting and not any(types):  # every form is false: nothing is allowed
            return [_not_allowed(path)]
        if not fitting:
            names: list[str] = []
            for each in types:
                names += [name for name in each or [] if name not in names]
            return [_wrong_type(node, names, value, path)]
        return self._best(forms, fitting, value, path, rule)

    def _best(
        self, forms: _Forms, fitting: list[int], value: Any, path: _Path, rule: str
    ) -> list[Problem]:
        """What is wrong with the form that fits a value best: the one whose fixed keys
        its keys match most, then with fewest problems. When every form fixes one key of
        it to other values, that key is what is wrong, and the values the forms allow it
        are named."""

        def fit(number: int) -> tuple[int, int]:
            wrong, right = forms.fixed[number]
            return len(wrong), -right

        closest = min(fit(number) for number in fitting)
        tied = [number for number in fitting if fit(number) == closest]
        wrong_keys = {tuple(forms.fixed[number][0]) for number in tied}
        if len(wrong_keys) == 1 and closest[0] == 1:
            key = next(iter(wrong_keys))[0]
            choices: list[Any] = []
            for number in tied:
                choices += [
                    choice
                    for choice in forms.fixed[number][0][key]
                    if not any(_same(choice, before) for before in choices)
                ]
            return [_not_a_choice(choices, value[key], (*path, key), rule)]
        best = min(tied, key=lambda number: (_errors(forms.problems(number)), number))
        return forms.problems(best)

    def _type_of(self, form: Any) -> list[str] | None:
        """The types a form allows, following a $ref to them; None for any."""
        if form is False:
            return []
        form = self._through_refs(form, "type")
        if not isinstance(form, dict) or "type" not in form:
            return None
        wanted = form["type"]
        return [wanted] if isinstance(wanted, str) else list(wanted)

    def _fixed_keys(self, form: Any, value: Any) -> tuple[dict[str, list[Any]], int]:
        """The keys of a map that a form fixes (with a const or an enum, such as a
        ``type`` key) to other values, with the values it allows each; and how many it
        fixes to the map's own values."""
        form = self._through_refs(form, "properties")
        properties = form.get("properties") if isinstance(form, dict) else None
        wrong: dict[str, list[Any]] = {}
        right = 0
        if not isinstance(value, dict) or not isinstance(properties, dict):
            return wrong, right
        for name, schema in properties.items():
            choices = self._fixed(schema)
            if choices is None or name not in value:
                continue
            if any(_same(value[name], choice) for choice in choices):
                right += 1
            else:
                wrong[name] = choices
        return wrong, right

    def _fixed(self, schema: Any) -> list[Any] | None:
        """The values a key's schema fixes it to, with a const or an enum; None if it
        does not."""
        schema = self._through_refs(schema, "const", "enum")
        if not isinstance(schema, dict):
            return None
        if "const" in schema:
            return [schema["const"]]
        if isinstance(schema.get("enum"), list):
            return list(schema["enum"])
        return None

    def _through_refs(self, form: Any, *keywords: str) -> Any:
        """``form``, or the schema its $ref leads to (and theirs), until one has one of
        ``keywords`` or there is no $ref to follow."""
        seen: set[int] = set()
        while (
            isinstance(form, dict)
            and not any(keyword in form for keyword in keywords)
            and "$ref" in form
            and id(form) not in seen
        ):
            seen.add(id(form))
            form = self._schema.resolve(form["$ref"])
        return form


class _Forms:
    """The forms a value may take (``anyOf``, ``oneOf``), each checked only when what it
    says is needed. A form that fixes one of the value's keys to other values (with a
    ``const`` or an ``enum``) cannot be taken, so it is checked only to say what is wrong
    with it, should it fit best: an action's inner actions are then checked once, by the
    form for its type, not once by every form that holds actions."""

    def __init__(self, checker: _Checker, forms: list[Any], value: Any, path: _Path) -> None:
        self.forms = forms
        self.numbers = range(len(forms))
        self.fixed = [checker._fixed_keys(form, value) for form in forms]
        self._checker = checker
        self._value = value
        self._path = path
        self._found: dict[int, list[Problem]] = {}

    def takes(self, number: int) -> bool:
        """Whether the value takes form ``number``."""
        return not self.fixed[number][0] and _passes(self.problems(number))

    def problems(self, number: int) -> list[Problem]:
        """What the value breaks of form ``number``, checked the first time it is asked."""
        if number not in self._found:
            self._found[number] = self._checker.problems(
                self.forms[number], self._value, self._path
            )
        return self._found[number]


# Problems ----------------------------------------------------------------------------------


def _not_allowed(path: _Path) -> Problem:
    return _problem(path, "schema-not-allowed", "not allowed here", key=True)


def _problem(
    path: _Path,
    rule: str,
    message: str,
    *,
    key: bool = False,
    severity: str = "error",
) -> Problem:
    return Problem(path, key, severity, rule, f"{_subject(path)}: {message}")


def _deprecated(node: dict[str, Any], path: _Path) -> Problem:
    return _problem(
        path, "schema-deprecated", "is deprecated" + _about(node), key=True, severity="warning"
    )


def _wrong_type(node: dict[str, Any], names: list[str], value: Any, path: _Path) -> Problem:
    wanted = _choices([_TYPES[name] for name in names], "or")
    return _problem(
        path, "schema-type", f"should be {wanted}, but is {_what(value)}" + _about(node)
    )


def _not_one_of(node: dict[str, Any], value: Any, path: _Path) -> Problem:
    return _not_a_choice(node["enum"], value, path, "schema-enum", _about(node))


def _not_a_choice(
    choices: list[Any], value: Any, path: _Path, rule: str, about: str = ""
) -> Problem:
    """A value that is none of ``choices``, naming them (text listed in several cases
    once, as first listed), and the one meant when one is close."""
    if not choices:
        return _not_allowed(path)
    close = None
    if isinstance(value, str):
        close = util.closest(value, [choice for choice in choices if isinstance(choice, str)])
    choices = _once(choices)
    if len(choices) == 1:
        message = f"should be {_shown(choices[0])}, but is {_what(value)}"
    else:
        shown = [_shown(choice) for choice in choices]
        message = f"{_shown(value)} is not one of {_choices(shown, 'or')}"
    if close is not None:
        message += f": did you mean {_shown(close)}?"
    return _problem(path, rule, message + about)


def _once(choices: list[Any]) -> list[Any]:
    """``choices`` without text that differs from text before it only by case."""
    kept: list[Any] = []
    seen: set[str] = set()
    for choice in choices:
        if isinstance(choice, str):
            if util.ascii_lower(choice) in seen:
                continue
            seen.add(util.ascii_lower(choice))
        kept.append(choice)
    return kept


def _missing(name: str, schema: Any, path: _Path) -> Problem:
    about = _about(schema) if isinstance(schema, dict) else ""
    return _problem(path, "schema-required", f"has no {name}, which it needs{about}", key=True)


def _unknown_key(key: str, names: list[str], patterns: list[str], path: _Path) -> Problem:
    close = util.closest(key, names)
    if close is not None:
        told = f": did you mean {close}?"
    elif len(names) == 1:
        told = f" (the only key here is {names[0]})"
    elif names:
        told = f" (the keys here are {_choices(names, 'and')})"
    elif patterns:
        told = f" (a key here must match {_choices(patterns, 'or')})"
    else:
        told = " (no keys are allowed here)"
    return _problem((*path, key), "schema-unknown-key", "not a key here" + told, key=True)


def _size(node: dict[str, Any], size: int, noun: str, keyword: str, path: _Path) -> list[Problem]:
    """What a map's keys or a list's items break of minProperties and maxProperties, or
    minItems and maxItems."""
    least, most = node.get("min" + keyword), node.get("max" + keyword)
    if least is not None and size < least:
        message = (
            "is empty"
            if size == 0
            else f"has {_count(size, noun)}, fewer than the {least} it needs"
        )
        return [_problem(path, "schema-count", message + _about(node), key=True)]
    if most is not None and size > most:
        message = f"has {_count(size, noun)}, more than the {most} it may have"
        return [_problem(path, "schema-count", message + _about(node), key=True)]
    return []


def _repeats(items: list[Any], path: _Path) -> list[Problem]:
    found = []
    for number, item in enumerate(items):
        for before in range(number):
            if _same(item, items[before]):
                message = f"the same as item {before} before it, where each item must differ"
                found.append(_problem((*path, number), "schema-unique", message))
                break
    return found


def _range(node: dict[str, Any], value: int | float, path: _Path) -> list[Problem]:
    shown = _shown(value)
    broken = []
    if "minimum" in node and value < node["minimum"]:
        broken.append(f"{shown} is less than {_shown(node['minimum'])}")
    if "exclusiveMinimum" in node and value <= node["exclusiveMinimum"]:
        broken.append(f"{shown} is not more than {_shown(node['exclusiveMinimum'])}")
    if "maximum" in node and value > node["maximum"]:
        broken.append(f"{shown} is more than {_shown(node['maximum'])}")
    if "exclusiveMaximum" in node and value >= node["exclusiveMaximum"]:
        broken.append(f"{shown} is not less than {_shown(node['exclusiveMaximum'])}")
    if "multipleOf" in node and not _multiple(value, node["multipleOf"]):
        broken.append(f"{shown} is not a multiple of {node['multipleOf']}")
    return [_problem(path, "schema-range", message + _about(node)) for message in broken]


def _multiple(value: int | float, divisor: int) -> bool:
    if isinstance(value, float):
        if not value.is_integer():
            return False
        value = int(value)
    return value % divisor == 0


# Values as messages show them ----------------------------------------------------------------


def _subject(path: _Path) -> str:
    """The path to a value, written as the get commands read one."""
    if not path:
        return "the document"
    written = ""
    for step in path:
        written = (
            f"{written}[{step}]" if isinstance(step, int) else field_paths.key_path(written, step)
        )
    return written


def _shown(value: Any) -> str:
    """A value as YAML writes it, when it is a scalar on one line."""
    if isinstance(value, dict):
        return "a map"
    if isinstance(value, list):
        return "a list"
    if isinstance(value, str) and "\n" in value:
        lines = value.count("\n") + (0 if value.endswith("\n") else 1)
        return f"text of {_count(lines, 'line')}"
    return yaml_text.dumps(value).rstrip("\n")


def _what(value: Any) -> str:
    """What a value is, for a message saying what it should have been."""
    if isinstance(value, str):
        return _shown(value) if "\n" in value else f"the text {_shown(value)}"
    if _number(value):
        return f"the number {_shown(value)}"
    return _shown(value)


def _about(node: Any) -> str:
    """The schema's own description of a value, to follow a message about it."""
    written = node.get("description") if isinstance(node, dict) else None
    if not isinstance(written, str):
        return ""
    text = _LINE_SPACE.sub(" ", written.strip(" \t\r\n")).removesuffix(".")
    return f" ({text})" if text else ""


def _choices(items: list[str], word: str) -> str:
    """``a, b or c``, or with ``and``."""
    if len(items) == 1:
        return items[0]
    return f"{', '.join(items[:-1])} {word} {items[-1]}"


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}" if number == 1 else f"{number} {noun}s"


# Types and equality ------------------------------------------------------------------------


def _number(value: Any) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)


def _whole(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _admits(name: str, value: Any) -> bool:
    """Whether the type ``name`` takes ``value``: a whole number is a number, and a float
    with nothing after the point is a whole number, as JSON Schema counts them."""
    if name == "integer":
        return _whole(value) or (
            isinstance(value, float) and math.isfinite(value) and value.is_integer()
        )
    if name == "number":
        return _number(value)
    kinds = {"null": type(None), "boolean": bool, "string": str, "object": dict, "array": list}
    return isinstance(value, kinds[name]) and (name == "boolean" or not isinstance(value, bool))


def _same(first: Any, second: Any) -> bool:
    """JSON's equality: true is not 1, 1 is 1.0, and a map's keys in any order."""
    if isinstance(first, bool) or isinstance(second, bool):
        return isinstance(first, bool) and isinstance(second, bool) and first == second
    if _number(first) and _number(second):
        return bool(first == second)
    if isinstance(first, list) and isinstance(second, list):
        return len(first) == len(second) and all(
            _same(a, b) for a, b in zip(first, second, strict=True)
        )
    if isinstance(first, dict) and isinstance(second, dict):
        return first.keys() == second.keys() and all(
            _same(first[key], second[key]) for key in first
        )
    return type(first) is type(second) and first == second


def _passes(problems: list[Problem]) -> bool:
    return _errors(problems) == 0


def _errors(problems: list[Problem]) -> int:
    return sum(1 for problem in problems if problem.severity == "error")


def _needs(forms: list[Any]) -> list[str]:
    """When every form only names keys that are required, each form's keys; else none."""
    needs = []
    for form in forms:
        if not isinstance(form, dict) or not form.get("required"):
            return []
        if any(keyword not in ("required", "description", "title", "$comment") for keyword in form):
            return []
        needs.append(_choices(list(form["required"]), "and"))
    return needs


# Patterns ----------------------------------------------------------------------------------


def _python_pattern(pattern: str) -> str:
    """An ECMA 262 pattern as Python reads it alike: ``$`` the end of the text (Python's
    also matches before a final line break), ``(?<name>`` a named group, and ``\\p{L}``,
    a Unicode general category, the characters in it."""
    written: list[str] = []
    at, in_class = 0, False
    while at < len(pattern):
        char = pattern[at]
        if char == "\\" and at + 1 < len(pattern):
            escape, at = _escape(pattern, at, in_class=in_class)
            written.append(escape)
            continue
        if in_class:
            in_class = char != "]"
        elif char == "[":
            in_class = True
        elif char == "$":
            char = r"\Z"
        elif pattern.startswith("(?<", at) and pattern[at + 3 : at + 4] not in ("=", "!"):
            written.append("(?P<")
            at += 3
            continue
        written.append(char)
        at += 1
    return "".join(written)


def _escape(pattern: str, at: int, *, in_class: bool) -> tuple[str, int]:
    """The escape at ``at`` as Python reads it, and where the pattern goes on: as written,
    but for ``\\p{X}`` (and ``\\P{X}`` outside a class), which Python's re does not have."""
    property_escape = _PROPERTY.match(pattern, at)
    if property_escape is None:
        return pattern[at : at + 2], at + 2
    category, negated = property_escape.group("name"), property_escape.group(1) == "P"
    if negated and in_class:
        raise re.error("\\P inside a class")
    ranges = _category_ranges(category)
    if in_class:
        return ranges, property_escape.end()
    return f"[{'^' if negated else ''}{ranges}]", property_escape.end()


_PROPERTY = re.compile(r"\\([pP])\{(?P<name>[A-Za-z]{1,2})\}")


@functools.cache
def _category_ranges(category: str) -> str:
    """The characters of a Unicode general category (``L``, or ``Lu``), as the inside of
    a class: a raise of re.error for a name that is not one."""
    if category[0] not in "LMNPSZC":
        raise re.error(f"no Unicode category {category}")
    starts: list[tuple[int, int]] = []
    for point in range(sys.maxunicode + 1):
        if unicodedata.category(chr(point)).startswith(category):
            if starts and starts[-1][1] == point - 1:
                starts[-1] = (starts[-1][0], point)
            else:
                starts.append((point, point))
    if not starts:
        raise re.error(f"no Unicode category {category}")
    return "".join(
        f"\\U{first:08x}" if first == last else f"\\U{first:08x}-\\U{last:08x}"
        for first, last in starts
    )


def _escaped(name: str) -> str:
    """A key as a JSON Pointer writes it."""
    return name.replace("~", "~0").replace("/", "~1")
