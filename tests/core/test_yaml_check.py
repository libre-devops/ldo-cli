"""core.yaml_check: what stops YAML being read, and what its readers read differently.

Every case in fakes/shared/yaml-check.json, which LibreDevOpsHelpers' Test-LdoYaml meets
too; YAML 1.1's numbers against PyYAML itself; and Terraform's dates as Terraform 1.16.1's
yamldecode gave them, since Terraform cannot run here.
"""

import math
import random

import pytest
import yaml

from fakes.shared_cases import cases, ids
from libre_devops_helpers.core import json_schema, yaml_check

CHECK = cases("yaml-check")


@pytest.mark.parametrize("case", CHECK, ids=ids(CHECK))
def test_shared_case(case):
    notes = yaml_check.check(case["text"])
    found = [[note.line, note.column, note.severity, note.rule, note.message] for note in notes]
    assert found == case["notes"]


# YAML 1.1's numbers -------------------------------------------------------------------------


def _number_like(count: int) -> list[str]:
    """Texts made of what numbers are written with, every one different."""
    pieces = list("000111777888_.eE+-:xbo3F")
    rng = random.Random(7)
    found = {"010", "0o17", "1_000", "12:30", "-0x1F", "0b101", "1e3", "0b_", "1:20:30.5"}
    while len(found) < count:
        found.add("".join(rng.choice(pieces) for _ in range(rng.randint(1, 6))))
    return sorted(found)


def _pyyaml(text: str):
    """What PyYAML makes of ``text`` as a plain value: a number, or None for anything else."""
    try:
        value = yaml.safe_load(f"a: {text}\n")["a"]
    except (yaml.YAMLError, ValueError, TypeError):  # 0b_ and the like: PyYAML fails too
        return None
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    if isinstance(value, float) and not math.isfinite(value):
        return None  # infinity and NaN are non-finite's, not number-form's
    return value


def test_yaml_1_1_numbers_are_read_as_pyyaml_reads_them():
    differ, numbers = [], 0
    for text in _number_like(3000):
        theirs, ours = _pyyaml(text), yaml_check.yaml11_number(text)
        numbers += theirs is not None
        if (type(theirs), theirs) != (type(ours), ours):
            differ.append((text, theirs, ours))
    assert differ == []
    assert numbers > 250  # enough of them are numbers for the test to bite


# Terraform's dates --------------------------------------------------------------------------

# What Terraform 1.16.1's yamldecode gave for each, written plain; None where it kept the
# text as it was.
TERRAFORM_DATES = [
    ("2026-09-24", "2026-09-24T00:00:00Z"),
    ("2026-9-4", "2026-09-04T00:00:00Z"),
    ("2026-09-24T10:00:00.5+01:00", "2026-09-24T10:00:00+01:00"),
    ("2026-09-24 10:00:00", "2026-09-24T10:00:00Z"),
    ("2026-09-24  1:2:3", "2026-09-24T01:02:03Z"),
    ("2026-09-24t10:00:00+00:60", "2026-09-24T10:00:00+01:00"),
    ("2026-09-24T10:00:00,5Z", "2026-09-24T10:00:00Z"),
    ("2026-09-24T10:00:00-00:00", "2026-09-24T10:00:00Z"),
    ("2026-09-24T10:00:00+24:00", "2026-09-24T10:00:00+24:00"),
    ("2024-02-29", "2024-02-29T00:00:00Z"),
    ("0000-02-29", "0000-02-29T00:00:00Z"),
    ("2026-02-30", None),
    ("1900-02-29", None),
    ("2026-04-31", None),
    ("2026-13-01", None),
    ("2026-09-24T24:00:00Z", None),
    ("2026-09-24T10:60:00Z", None),
    ("2026-09-24T10:00:00+25:00", None),
    ("2026-09-24T10:00:00+00:61", None),
    ("2026-09-24T10:00:00+01", None),
    ("2026-09-24T10:00:00", None),
    ("2026-09-24 10:00:00 +01:00", None),
    ("2026-09-24T10:00:00.Z", None),
    ("26-09-24", None),
]


@pytest.mark.parametrize(
    ("text", "expected"), TERRAFORM_DATES, ids=[t for t, _e in TERRAFORM_DATES]
)
def test_dates_are_rewritten_as_terraform_rewrites_them(text, expected):
    rewritten = yaml_check.terraform_date(text)
    assert (None if rewritten == text else rewritten) == (None if expected == text else expected)


@pytest.mark.parametrize(
    ("text", "expected"),
    [("yes", True), ("On", True), ("Y", True), ("OFF", False), ("n", False)]
    + [(text, None) for text in ("true", "yEs", "nope", "", "0")],
)
def test_a_word_is_a_boolean_as_terraform_takes_it(text, expected):
    assert yaml_check.terraform_boolean(text) is expected


# What the cases do not reach ----------------------------------------------------------------


def test_a_note_is_sorted_into_place_with_the_reader_s_own():
    notes = yaml_check.check("a: 1\nb: on\na: 2\n")
    assert [(note.line, note.rule) for note in notes] == [(2, "boolean-word"), (3, "duplicate-key")]


def test_a_tagged_or_quoted_value_is_what_it_says_everywhere():
    assert yaml_check.check("a: !!str yes\nb: 'on'\nc: \"2026-09-24\"\nd: !!float 010\n") == []


def test_a_schema_checks_each_document_and_its_notes_take_their_places():
    schema = json_schema.Schema({"required": ["name"]}, "rule.schema.json")
    notes = yaml_check.check("name: on\n---\nkind: x\n", schema)
    assert [(note.line, note.column, note.rule) for note in notes] == [
        (1, 7, "boolean-word"),
        (3, 1, "schema-required"),
    ]
