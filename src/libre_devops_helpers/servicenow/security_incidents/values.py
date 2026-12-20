"""Turning what a person gives for a field into what ServiceNow stores, checked against the
field as the instance defines it.

A choice is given by its value or its label (``1``, ``1 - High`` or ``High``); a reference by
its sys_id or by the name it is shown by (a group's name, a person's name, user ID or
email); a list of either with commas between. Anything that does not fit (a choice the field
has not got, a name that finds nobody, or finds two) stops the raise before anything is sent.
"""

from __future__ import annotations

import re
from typing import Protocol

from libre_devops_helpers.core import brand
from libre_devops_helpers.core.errors import AmbiguousError, InputError
from libre_devops_helpers.core.util import ascii_lower, closest
from libre_devops_helpers.servicenow.security_incidents.models import Choice, Field

# The types whose value is a number.
_NUMBERS = frozenset({"integer", "decimal", "float", "longint", "percent_complete"})
# The types whose value is a date, or a date and a time.
_DATES = frozenset({"glide_date_time", "glide_date", "due_date"})
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}(?: \d{2}:\d{2}(?::\d{2})?)?")
_NUMBER = re.compile(r"-?\d+(?:\.\d+)?")
_TRUE = frozenset({"true", "yes", "1"})
_FALSE = frozenset({"false", "no", "0"})
# The "1 - " a label such as "1 - High" starts with.
_RANK = re.compile(r"^\d+\s*-\s*")
# How many choices an error names before it stops.
_NAMED = 12


class Lookup(Protocol):
    """What resolving a reference needs: the record of a table that some text names."""

    def reference(self, table: str, text: str) -> tuple[str, str]:
        """The record's sys_id, and the name it is shown by."""


def resolve(field: Field, text: str, lookup: Lookup, *, depends_on: str = "") -> tuple[str, str]:
    """``text`` for ``field``, as the value ServiceNow stores and as a person reads it.

    ``depends_on`` is the stored value of the field this one's choices depend on (the
    category, for a subcategory), when it is being set too.
    """
    if not field.settable:
        why = "the instance fills it in" if field.system else "it is read only"
        raise InputError(f"{field.name} cannot be set: {why}")
    if field.kind == "glide_list":
        return _many(field, text, lookup)
    if not field.free_text:
        return choice(field, text, depends_on=depends_on)
    if field.kind == "reference" and field.reference:
        return lookup.reference(field.reference, text)
    return _plain(field, text), text


def choice(field: Field, text: str, *, depends_on: str = "") -> tuple[str, str]:
    """The choice of ``field`` that ``text`` is: by its value, else its label, else its
    label without the rank it starts with (``High`` for ``1 - High``), case ignored."""
    offered = [one for one in field.choices if not depends_on or one.depends_on in ("", depends_on)]
    for match in (_by_value, _by_label, _by_bare_label):
        found = {one.value: one for one in offered if match(one, text)}
        if len(found) == 1:
            one = next(iter(found.values()))
            return one.value, one.label
        if len(found) > 1:
            labels = ", ".join(f"{one.label} ({one.value})" for one in found.values())
            raise AmbiguousError(
                f"{field.name}: {text!r} could be any of {labels}",
                hint="give the value in brackets",
            )
    raise InputError(f"{field.name} has no choice {text!r}", hint=_choices_hint(field, text))


def _by_value(one: Choice, text: str) -> bool:
    return one.value == text


def _by_label(one: Choice, text: str) -> bool:
    return ascii_lower(one.label) == ascii_lower(text)


def _by_bare_label(one: Choice, text: str) -> bool:
    return ascii_lower(_RANK.sub("", one.label)) == ascii_lower(text)


def _choices_hint(field: Field, text: str) -> str:
    labels = list(dict.fromkeys(one.label for one in field.choices))
    near = closest(text, labels)
    shown = ", ".join(labels[:_NAMED]) + (", ..." if len(labels) > _NAMED else "")
    lead = f"did you mean {near!r}? " if near else ""
    listing = brand.command(f"snow sir choices {field.name}")
    return f"{lead}it takes {shown} ({listing} lists them)"


def _many(field: Field, text: str, lookup: Lookup) -> tuple[str, str]:
    """A list field: each item, with commas between, as a reference or a choice."""
    stored: list[str] = []
    shown: list[str] = []
    for item in (part.strip() for part in text.split(",")):
        if not item:
            continue
        if field.choices:
            value, label = choice(field, item)
        elif field.reference:
            value, label = lookup.reference(field.reference, item)
        else:
            value, label = item, item
        stored.append(value)
        shown.append(label)
    if not stored:
        raise InputError(f"{field.name}: give at least one, with commas between")
    return ",".join(stored), ", ".join(shown)


def _plain(field: Field, text: str) -> str:
    """A value of no choices and no reference, checked against the field's type."""
    if field.kind == "boolean":
        lowered = text.strip().lower()
        if lowered in _TRUE | _FALSE:
            return "true" if lowered in _TRUE else "false"
        raise InputError(f"{field.name} takes true or false, not {text!r}")
    if field.kind in _NUMBERS and not _NUMBER.fullmatch(text.strip()):
        raise InputError(f"{field.name} takes a number, not {text!r}")
    if field.kind in _DATES and not _DATE.fullmatch(text.strip()):
        raise InputError(
            f"{field.name} takes a date, not {text!r}",
            hint="give it as YYYY-MM-DD or YYYY-MM-DD HH:MM:SS, in UTC",
        )
    if field.max_length is not None and len(text) > field.max_length:
        raise InputError(
            f"{field.name} takes {field.max_length} characters at most; this has {len(text)}"
        )
    return text.strip() if field.kind in _NUMBERS | _DATES else text
