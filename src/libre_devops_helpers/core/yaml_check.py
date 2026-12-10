"""YAML checked for what stops it being read, and for what its readers read differently.

ldo reads YAML as YAML 1.2 does (``core.yaml_reader``), as yq does. Other readers differ,
and the one that matters most for infrastructure as code, Terraform's ``yamldecode``
(go-cty-yaml), agrees with neither 1.2 nor 1.1:

- it reads ``y``, ``yes``, ``on``, ``n``, ``no`` and ``off`` as booleans, as YAML 1.1 does,
  keys included, so the keys ``on`` and ``yes`` are both ``"true"`` and one replaces the
  other
- it rewrites a date as RFC 3339 text: ``2026-09-24`` is ``"2026-09-24T00:00:00Z"``, and a
  time loses its fraction of a second
- it refuses ``.nan``, and reads ``.inf`` but cannot then write it to a plan or state
- it reads numbers as YAML 1.2 does: ``010`` is 10, and ``12:30`` and ``1_000`` are text

YAML 1.1 (PyYAML, so Ansible and yamllint) types more: ``010`` is 8, ``12:30`` is 750,
``1_000`` is 1000 (as yq has it too), and ``0o17`` and ``1e3`` are text.

Rules, each a warning: ``boolean-word``, ``date`` (values and keys), ``number-form`` and
``non-finite`` (values), and the reader's own ``duplicate-key``. What the reader refuses is
an error, by the reader's rule (``not-yaml``, ``tag`` ...), and an input with no document
is ``empty``. The reader stops at its first error, so a text has one at most.

Given a schema (``core.json_schema``), each document read is checked against it too, and
each problem placed at the key or value at fault: the rules are ``schema-required``,
``schema-enum`` and the like. A text that cannot be read is not checked against it.

Public API::

    from libre_devops_helpers.core import yaml_check

    for note in yaml_check.check(text):
        print(note.line, note.column, note.severity, note.rule, note.message)

    schema = json_schema.Schema.from_text(schema_text, "rule.schema.json")
    notes = yaml_check.check(text, schema)
"""

from __future__ import annotations

import calendar
import re
from typing import Any, TypeVar

from libre_devops_helpers.core import json_schema, yaml_reader, yaml_text
from libre_devops_helpers.core.json_text import Note

# The words Terraform and YAML 1.1 read as booleans (PyYAML leaves y and n as text).
_BOOLEAN_WORDS = {
    word: truth
    for truth, words in ((True, "y Y yes Yes YES on On ON"), (False, "n N no No NO off Off OFF"))
    for word in words.split()
}

# A date or time, as YAML 1.1 (PyYAML) types one.
_YAML11_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}"
    r"|[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}(?:[Tt]|[ \t]+)[0-9]{1,2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]*)?"
    r"(?:[ \t]*(?:Z|[-+][0-9]{1,2}(?::[0-9]{2})?))?"
)

# Terraform's dates: go-cty-yaml tries Go's time.Parse with these layouts, in order: a date
# and time with a zone (T or t between), a date and time with a space and no zone, and a
# date. A month, day, hour, minute or second is one digit or two; a run of spaces is one
# space; a fraction of a second follows a point or a comma; a zone is Z or +hh:mm.
_TERRAFORM_DATE = r"(?P<year>[0-9]{4})-(?P<month>[0-9]{1,2})-(?P<day>[0-9]{1,2})"
_TERRAFORM_TIME = (
    r"(?P<hour>[0-9]{1,2}):(?P<minute>[0-9]{1,2}):(?P<second>[0-9]{1,2})(?:[.,][0-9]+)?"
)
_TERRAFORM_LAYOUTS = (
    re.compile(_TERRAFORM_DATE + "[Tt]" + _TERRAFORM_TIME + r"(?P<zone>Z|[-+][0-9]{2}:[0-9]{2})"),
    re.compile(_TERRAFORM_DATE + " +" + _TERRAFORM_TIME),
    re.compile(_TERRAFORM_DATE),
)

# Numbers as YAML 1.1 (PyYAML) types them; infinity and NaN are non-finite's.
_YAML11_INT = re.compile(
    r"[-+]?0b[0-1_]+|[-+]?0[0-7_]+|[-+]?(?:0|[1-9][0-9_]*)|[-+]?0x[0-9a-fA-F_]+"
    r"|[-+]?[1-9][0-9_]*(?::[0-5]?[0-9])+"
)
_YAML11_FLOAT = re.compile(
    r"[-+]?[0-9][0-9_]*\.[0-9_]*(?:[eE][-+][0-9]+)?|\.[0-9][0-9_]*(?:[eE][-+][0-9]+)?"
    r"|[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+\.[0-9_]*"
)
# Numbers yq reads as YAML 1.1 does, where 1.2 has text: in binary, and in hexadecimal with
# a sign (and any with underscores, but in base 60).
_YQ_AS_YAML11 = re.compile(r"[-+]?0b[01_]+|[-+]0x[0-9a-fA-F_]+")

_Number = TypeVar("_Number", int, float)

# A whole number past Python's int_max_str_digits cannot be written in a message, as the reader
# refuses one in YAML 1.2.
_TOO_BIG = 10**4300

_NON_FINITE = re.compile(r"[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN)")


def check(text: str, schema: json_schema.Schema | None = None) -> list[Note]:
    """What is wrong with ``text`` as YAML, in order: what stops it being read (an error,
    the first only), warnings where readers read it differently, and with a ``schema``
    what each document breaks of it."""
    found = yaml_reader.scan(text)
    notes = list(found.notes)
    for plain in found.plains:
        note = _plain_note(plain)
        if note is not None:
            notes.append(note)
    if found.error is not None:
        notes.append(_error_note(found.error))
    if schema is not None and found.places is not None:
        notes += _schema_notes(schema, found.documents, found.places)
    return sorted(notes, key=lambda note: (note.line, note.column))


def terraform_boolean(text: str) -> bool | None:
    """What Terraform's ``yamldecode`` makes of ``text`` written plain when it takes it for
    a boolean, as YAML 1.1 does and this package's reader does not (``yes``, ``on``,
    ``off`` ...). None when it does not."""
    return _BOOLEAN_WORDS.get(text)


def terraform_date(text: str) -> str | None:
    """What Terraform's ``yamldecode`` makes of ``text`` written plain when it takes it for
    a date: RFC 3339 text, with no fraction of a second. None when it does not."""
    for layout in _TERRAFORM_LAYOUTS:
        found = layout.fullmatch(text)
        if found:
            return _rfc3339(found.groupdict())
    return None


def yaml11_number(text: str) -> int | float | None:
    """What YAML 1.1 (PyYAML) makes of ``text`` written plain when it takes it for a
    number, but for infinity and NaN. None when it does not, and for a whole number of more
    than 4300 digits, which Python cannot write."""
    try:
        if _YAML11_INT.fullmatch(text):
            return _yaml11_whole(text.replace("_", ""))
        if _YAML11_FLOAT.fullmatch(text):
            return _yaml11_real(text.replace("_", ""))
    except ValueError:  # 0b_ and the like, which PyYAML cannot make a number of either
        return None
    return None


def _yaml11_whole(text: str) -> int:
    whole = _yaml11_digits(text)
    if abs(whole) >= _TOO_BIG:
        raise ValueError(f"{text[:20]}... has more digits than Python writes")
    return whole


# Notes -------------------------------------------------------------------------------------


def _schema_notes(
    schema: json_schema.Schema, documents: list[Any], places: yaml_reader.Places
) -> list[Note]:
    notes = []
    for number, document in enumerate(documents):
        for problem in schema.check(document):
            line, column = places.at(number, problem.path, key=problem.key)
            notes.append(Note(line, column, problem.severity, problem.rule, problem.message))
    return notes


def _error_note(error: Exception) -> Note:
    if isinstance(error, yaml_reader.NotYamlError):
        hint = f" ({error.hint})" if error.hint else ""
        return Note(error.line, error.column, "error", error.rule, error.detail + hint)
    return Note(1, 1, "error", "empty", str(error))


def _plain_note(plain: yaml_reader.Plain) -> Note | None:
    message = _boolean_word(plain) or _date(plain)
    rule = "boolean-word" if plain.text in _BOOLEAN_WORDS else "date"
    if message is None and not plain.key:
        message, rule = _non_finite(plain.text), "non-finite"
        if message is None:
            message, rule = _number_form(plain.text), "number-form"
    if message is None:
        return None
    return Note(plain.line, plain.column, "warning", rule, message)


def _boolean_word(plain: yaml_reader.Plain) -> str | None:
    truth = _BOOLEAN_WORDS.get(plain.text)
    if truth is None:
        return None
    word = "true" if truth else "false"
    if plain.key:
        return (
            f'the key {plain.text} is text, as YAML 1.2 and yq read it, but "{word}" to '
            f"Terraform's yamldecode and YAML 1.1, so the same key as any other meaning {word} "
            "in its map: quote it"
        )
    return (
        f"{plain.text} is text, as YAML 1.2 and yq read it, but {word} to Terraform's "
        f"yamldecode and YAML 1.1: quote it to keep it text, or write {word}"
    )


def _date(plain: yaml_reader.Plain) -> str | None:
    rewritten = terraform_date(plain.text)
    if rewritten == plain.text:  # written as Terraform writes it, so it reads the same
        rewritten = None
    yaml11 = _YAML11_TIMESTAMP.fullmatch(plain.text)
    if rewritten is None and yaml11 is None:
        return None
    others = []
    if rewritten is not None:
        others.append(f'Terraform\'s yamldecode makes it "{rewritten}"')
    if yaml11 is not None:
        kind = "a date and time" if ":" in plain.text else "a date"
        others.append(f"YAML 1.1 {kind}" if others else f"{kind} to YAML 1.1")
    readers = "YAML 1.2 and yq" if rewritten is not None else "YAML 1.2, yq and Terraform"
    written = f"the key {plain.text}" if plain.key else plain.text
    return (
        f"{written} is text, as {readers} read it, but {', and '.join(others)}: "
        "quote it to keep it as written"
    )


def _non_finite(text: str) -> str | None:
    if not _NON_FINITE.fullmatch(text):
        return None
    if "nan" in text.lower():
        what = "NaN (not a number), which Terraform's yamldecode refuses"
    else:
        what = "infinity, which Terraform's yamldecode reads but cannot write to a plan or state"
    return f"{text} is {what}, and JSON cannot hold: quote it to keep it text"


def _number_form(text: str) -> str | None:
    theirs = yaml11_number(text)
    ours = yaml_reader.core_value(text)
    if theirs is None and (isinstance(ours, bool) or not isinstance(ours, int | float)):
        return None
    if theirs is not None and type(theirs) is type(ours) and theirs == ours:
        return None
    yq = " and yq" if theirs is not None and _yq_as_yaml11(text) else ""
    readers = f"to YAML 1.1 (PyYAML, Ansible){yq}"
    if isinstance(ours, str):
        return (
            f"{text} is text, as YAML 1.2 and Terraform read it, but {_shown(theirs)} "
            f"{readers}: quote it to keep it text, or write {_shown(theirs)} for the number"
        )
    return (
        f"{text} is {_shown(ours)}, as YAML 1.2 and Terraform read it, but {_shown(theirs)} "
        f"{readers}: write {_shown(ours)}, or quote it to keep it text"
    )


def _yq_as_yaml11(text: str) -> bool:
    return ("_" in text and ":" not in text) or _YQ_AS_YAML11.fullmatch(text) is not None


def _shown(value: Any) -> str:
    """A number as YAML every reader takes for that number, or ``text``."""
    if value is None:
        return "text"
    return yaml_text.dumps(value).rstrip("\n")


# Readers -----------------------------------------------------------------------------------


def _rfc3339(parts: dict[str, str | None]) -> str | None:
    """A date and time as Go's time.RFC3339 writes it, or None when Go's time.Parse
    refuses it: a month, day, hour, minute or second out of range."""
    year, month, day = (int(parts[name] or 0) for name in ("year", "month", "day"))
    hour, minute, second = (int(parts.get(name) or 0) for name in ("hour", "minute", "second"))
    if not 1 <= month <= 12 or not 1 <= day <= _days_in(month, year):
        return None
    if hour > 23 or minute > 59 or second > 59:
        return None
    zone = _zone(parts.get("zone"))
    if zone is None:
        return None
    return f"{year:04d}-{month:02d}-{day:02d}T{hour:02d}:{minute:02d}:{second:02d}{zone}"


def _days_in(month: int, year: int) -> int:
    if month == 2:
        return 29 if calendar.isleap(year) else 28
    return 30 if month in (4, 6, 9, 11) else 31


def _zone(written: str | None) -> str | None:
    """A zone as Go writes it in RFC 3339: Z for none and for an offset of nothing, else
    the offset in hours and minutes (+00:60 is +01:00). None for an offset Go refuses
    (more than 24 hours, or 60 minutes)."""
    if written is None or written == "Z":
        return "Z"
    hours, minutes = int(written[1:3]), int(written[4:6])
    if hours > 24 or minutes > 60:
        return None
    total = hours * 60 + minutes
    return "Z" if total == 0 else f"{written[0]}{total // 60:02d}:{total % 60:02d}"


def _yaml11_digits(text: str) -> int:
    sign = -1 if text.startswith("-") else 1
    digits = text.lstrip("+-")
    if digits.startswith("0b"):
        return sign * int(digits[2:], 2)
    if digits.startswith("0x"):
        return sign * int(digits[2:], 16)
    if ":" in digits:
        return sign * _base60([int(part) for part in digits.split(":")])
    if len(digits) > 1 and digits.startswith("0"):
        return sign * int(digits, 8)
    return sign * int(digits)


def _yaml11_real(text: str) -> float:
    sign = -1.0 if text.startswith("-") else 1.0
    digits = text.lstrip("+-")
    if ":" in digits:
        return sign * _base60([float(part) for part in digits.split(":")])
    return sign * float(digits)


def _base60(parts: list[_Number]) -> _Number:
    """``12:30`` as YAML 1.1 reads it: each part sixty times the next."""
    total = parts[0]
    for part in parts[1:]:
        total = total * 60 + part
    return total
