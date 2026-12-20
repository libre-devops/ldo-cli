"""core.json_schema: what a document breaks of a JSON Schema, and schemas it cannot check.

Every case in fakes/shared/json-schema.json, YAML through core.yaml_check and JSON through
core.json_text, which LibreDevOpsHelpers' Test-LdoYaml and Test-LdoJson -SchemaPath meet
too; and valid or not, as the jsonschema package says, for thousands of documents made by
breaking valid ones.
"""

import copy
import json
import random
from importlib.resources import files

import jsonschema
import pytest

from fakes.detections import SCHEMA as MODULE_SCHEMA
from fakes.detections import rule
from fakes.shared_cases import FOLDER, ids
from libre_devops_helpers.core import json_schema, json_text, yaml_check, yaml_reader
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.microsoft.detections import export_rule

SHARED = json.loads((FOLDER / "json-schema.json").read_text("utf-8"))
CHECKED = [case for case in SHARED["cases"] if "notes" in case]
REFUSED = [case for case in SHARED["cases"] if "refused" in case]


def _schema(document, name="test.schema.json"):
    return json_schema.Schema(document, name)


def _messages(document, value):
    return [problem.message for problem in _schema(document).check(value)]


@pytest.mark.parametrize("case", CHECKED, ids=ids(CHECKED))
def test_shared_case(case):
    schema = _schema(SHARED["schemas"][case["schema"]], case["schema"])
    if "yaml" in case:
        notes = yaml_check.check(case["yaml"], schema)
    else:
        notes = json_text.check(case["json"], schema)
    found = [[note.line, note.column, note.severity, note.rule, note.message] for note in notes]
    assert found == case["notes"]


@pytest.mark.parametrize("case", REFUSED, ids=ids(REFUSED))
def test_shared_refusal(case):
    with pytest.raises(InputError) as raised:
        _schema(SHARED["schemas"][case["schema"]], case["schema"])
    assert (str(raised.value), raised.value.hint or "") == (case["refused"], case["hint"])


# Valid or not, as jsonschema says ----------------------------------------------------------

JUNK = [None, True, 0, 1.5, -3, "", "x", "PT1H", "high", "T1234", "T12", [], {}, ["a"], {"a": 1}]


def _paths(value, path=()):
    yield path
    if isinstance(value, dict):
        for key, item in value.items():
            yield from _paths(item, (*path, key))
    elif isinstance(value, list):
        for number, item in enumerate(value):
            yield from _paths(item, (*path, number))


def _break(document, rng):
    """``document`` with one to three of its values changed, dropped, added to or misnamed."""
    document = copy.deepcopy(document)
    for _ in range(rng.randint(1, 3)):
        path = rng.choice([path for path in _paths(document) if path])
        parent = document
        for step in path[:-1]:
            parent = parent[step]
        junk, roll = copy.deepcopy(rng.choice(JUNK)), rng.random()
        if roll < 0.2 and isinstance(parent, dict):
            del parent[path[-1]]
        elif roll < 0.4 and isinstance(parent, dict):
            parent[rng.choice(["extra", f"{path[-1]}s", str(path[-1]).upper()])] = junk
        elif roll < 0.5 and isinstance(parent, list):
            parent.append(junk)
        else:
            parent[path[-1]] = junk
    return document


def _differ(schema_document, valid, count):
    ours, theirs = _schema(schema_document), jsonschema.Draft7Validator(schema_document)
    rng, differ, invalid = random.Random(11), [], 0
    for _ in range(count):
        document = _break(valid, rng)
        passes = not any(problem.severity == "error" for problem in ours.check(document))
        valid_to_them = theirs.is_valid(document)
        invalid += not valid_to_them
        if passes != valid_to_them:
            differ.append(document)
    return differ, invalid


def test_broken_rules_are_valid_or_not_as_jsonschema_says():
    valid = yaml_reader.parse(CHECKED[0]["yaml"]).documents[0]
    assert CHECKED[0]["notes"] == []  # the first case is a valid rule
    differ, invalid = _differ(SHARED["schemas"]["rule"], valid, 3000)
    assert differ == []
    assert 1000 < invalid < 2900  # enough of each for the test to bite


def test_broken_module_rules_are_valid_or_not_as_jsonschema_says():
    valid = yaml_reader.parse(export_rule(rule(), exporter="test").text).documents[0]
    jsonschema.validate(valid, MODULE_SCHEMA)
    differ, invalid = _differ(MODULE_SCHEMA, valid, 2000)
    assert differ == []
    assert 1000 < invalid < 1950


# Reading a schema --------------------------------------------------------------------------


def test_a_schema_is_read_from_json_text():
    schema = json_schema.Schema.from_text('{"type": "object"}', "rule.schema.json")
    assert [problem.message for problem in schema.check([])] == [
        "the document: should be a map, but is a list"
    ]


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("", "cannot read the schema s.json: the input is empty"),
        ("{", "cannot read the schema s.json: not JSON"),
        ('{"a": 1}\n{"b": 2}\n', "cannot read the schema s.json: it holds more than one document"),
    ],
    ids=["empty", "not-json", "two-documents"],
)
def test_a_schema_that_is_not_one_json_document_is_refused(text, message):
    with pytest.raises(InputError, match=message):
        json_schema.Schema.from_text(text, "s.json")


def test_a_reference_is_a_json_pointer_with_its_escapes():
    schema = {
        "$defs": {"a/b": {"type": "string"}, "c~d": {"type": "integer"}, "e f": {"const": 1}},
        "allOf": [{"minimum": 3}],
        "properties": {
            "slash": {"$ref": "#/$defs/a~1b"},
            "tilde": {"$ref": "#/$defs/c~0d"},
            "space": {"$ref": "#/$defs/e%20f"},
            "item": {"$ref": "#/allOf/0"},
            "root": {"$ref": "#"},
        },
    }
    value = {"slash": 1, "tilde": "x", "space": 2, "item": 1, "root": 2}
    assert _messages(schema, value) == [
        "slash: should be text, but is the number 1",
        "tilde: should be a whole number, but is the text x",
        "space: should be 1, but is the number 2",
        "item: 1 is less than 3",
        "root: 2 is less than 3",
    ]


def test_a_reference_into_a_list_must_name_an_item_in_it():
    with pytest.raises(InputError, match="names nothing in the schema"):
        _schema({"allOf": [True], "properties": {"a": {"$ref": "#/allOf/1"}}})
    with pytest.raises(InputError, match="names nothing in the schema"):
        _schema({"properties": {"a": {"$ref": "#/properties/a/type/x"}}})


def test_a_schema_s_own_id_may_end_in_a_hash():
    schema = {
        "$id": "https://example.org/s.json#",
        "$defs": {"n": {"type": "integer"}},
        "properties": {"a": {"$ref": "https://example.org/s.json#/$defs/n"}},
    }
    assert _messages(schema, {"a": "x"}) == ["a: should be a whole number, but is the text x"]


def test_unknown_keywords_and_annotations_are_passed_over():
    schema = {"title": "T", "format": "email", "x-custom": {"type": 5}, "default": 1}
    assert _messages(schema, "not an email") == []


# Checking ----------------------------------------------------------------------------------


def test_a_value_of_one_choice_is_told_the_choice():
    assert _messages({"enum": ["on"]}, "off") == [
        'the document: should be "on", but is the text "off"'
    ]


@pytest.mark.parametrize(
    ("word", "names", "meant"),
    [
        ("Severity", ["severity", "status"], "severity"),
        ("sevrity", ["severity"], "severity"),
        ("sev", ["severity"], None),
        ("Ab", ["ac", "ab"], "ab"),
        ("a", ["b", "c"], "b"),
        ("zz", ["severity"], None),
    ],
)
def test_the_name_meant_is_the_first_of_the_nearest_within_a_third_of_the_letters(
    word, names, meant
):
    schema = {"properties": dict.fromkeys(names, True), "additionalProperties": False}
    message = _messages(schema, {word: 1})[0]
    assert (f"did you mean {meant}?" in message) if meant else ("did you mean" not in message)


def test_a_number_that_is_whole_is_a_whole_number_and_multiples_count_whole_numbers():
    assert _messages({"type": "integer", "multipleOf": 5}, 10.0) == []
    assert _messages({"multipleOf": 2}, 3.5) == ["the document: 3.5 is not a multiple of 2"]
    assert _messages({"type": "integer"}, float("inf")) == [
        "the document: should be a whole number, but is the number .inf"
    ]


def test_true_and_1_differ_and_maps_are_the_same_in_any_order():
    assert _messages({"const": 1}, True) == ["the document: should be 1, but is true"]
    assert _messages({"const": 1}, 1.0) == []
    assert _messages({"const": {"a": 1, "b": [1, 2]}}, {"b": [1, 2.0], "a": 1}) == []
    assert _messages({"const": [1, 2]}, [1]) != []
    assert _messages({"uniqueItems": True}, [1, True, "1", {"a": 1}, {"a": True}]) == []


def test_a_form_of_any_type_is_the_best_fit_with_fewest_problems():
    schema = {"anyOf": [{"minimum": 3}, {"type": "string"}, False]}
    assert _messages(schema, 1) == ["the document: 1 is less than 3"]
    schema = {"oneOf": [{"type": "integer", "minimum": 3}, {"type": "integer", "maximum": 0}]}
    assert _messages(schema, 1) == ["the document: 1 is less than 3"]


def test_a_value_no_form_takes_by_its_type_is_told_every_type():
    schema = {"anyOf": [False, {"type": ["string", "null"]}, {"type": "string"}]}
    assert _messages(schema, 5) == ["the document: should be text or null, but is the number 5"]


def test_needs_one_of_is_only_said_when_the_forms_only_name_required_keys():
    keys_only = {"anyOf": [{"required": ["a", "b"]}, {"required": ["c"], "title": "C"}]}
    assert _messages(keys_only, {}) == ["the document: needs one of a and b or c"]
    more = {"anyOf": [{"required": ["a"]}, {"required": ["c"], "minProperties": 2}]}
    assert _messages(more, {}) == ["the document: has no a, which it needs"]
    assert _messages({"anyOf": [{"required": ["a"]}, True, {"required": []}]}, {}) == []


def test_if_with_no_branch_for_its_answer_says_nothing():
    schema = {"if": {"type": "string"}, "then": {"minLength": 2}}
    assert _messages(schema, 5) == []
    assert _messages(schema, "a") == ["the document: a has 1 character, fewer than the 2 it needs"]
    assert _messages({"if": {"type": "string"}, "else": {"minimum": 2}}, "a") == []


def test_deprecated_with_no_description_is_a_warning_alone():
    problems = _schema({"properties": {"old": {"deprecated": True}}}).check({"old": 1})
    assert [(p.severity, p.key, p.message) for p in problems] == [
        ("warning", True, "old: is deprecated")
    ]


def test_a_description_is_one_line_with_no_final_full_stop():
    schema = {"type": "string", "description": "  Two\n   lines.  "}
    assert _messages(schema, 1) == ["the document: should be text, but is the number 1 (Two lines)"]
    assert _messages({"type": "string", "description": " . "}, 1) == [
        "the document: should be text, but is the number 1"
    ]


@pytest.mark.parametrize(
    ("pattern", "text", "matches"),
    [
        (r"^a\$$", "a$", True),
        ("^[$]$", "$", True),
        ("^a$", "a\n", False),
        ("(?<=a)b", "ab", True),
        ("(?<!a)b", "ab", False),
        (r"\bé", "é", False),  # \b and \w are ASCII, as ECMA's are
        ("[^a]$", "b", True),
    ],
)
def test_a_pattern_reads_as_ecma_262_reads_it(pattern, text, matches):
    assert (_messages({"pattern": pattern}, text) == []) is matches


@pytest.mark.parametrize(
    ("pattern", "text", "matches"),
    [
        (r"^[\p{L}][\p{L}0-9._]*$", "é1.x", True),
        (r"^[\p{L}][\p{L}0-9._]*$", "1x", False),
        (r"^[\p{L}][\p{L}0-9._]*$", "ab-", False),
        (r"^\p{Lu}+$", "ÉA", True),
        (r"^\p{Lu}+$", "Éa", False),
        (r"^\P{L}+$", "12", True),
        (r"^\P{L}+$", "1a", False),
    ],
)
def test_a_unicode_category_is_the_characters_in_it(pattern, text, matches):
    assert (_messages({"pattern": pattern}, text) == []) is matches


@pytest.mark.parametrize("pattern", [r"[\P{L}]", r"\p{Q}", r"\p{Lq}"])
def test_a_category_python_cannot_have_is_refused_as_a_pattern(pattern):
    with pytest.raises(InputError, match="pattern"):
        _schema({"pattern": pattern})


# propertyNames and dependencies ------------------------------------------------------------

NAMED = {
    "type": "object",
    "properties": {"name": {"type": "string"}, "version": {"const": "v1.9"}},
    "propertyNames": {"enum": ["name", "version", "$schema"]},
}


def test_property_names_that_list_the_keys_tell_a_misspelt_one():
    found = _schema(NAMED).check({"name": "x", "versoin": "v1.9"})
    assert [(problem.rule, problem.message) for problem in found] == [
        ("schema-unknown-key", "versoin: not a key here: did you mean version?")
    ]
    assert _schema(NAMED).check({"name": "x", "version": "v1.9", "$schema": "s"}) == []


def test_property_names_through_a_reference_list_the_keys_too():
    schema = {
        "definitions": {"keys": {"enum": ["a", "b"]}},
        "propertyNames": {"$ref": "#/definitions/keys"},
    }
    assert [problem.rule for problem in _schema(schema).check({"a": 1, "c": 2})] == [
        "schema-unknown-key"
    ]


def test_property_names_of_any_other_kind_check_each_name_at_its_key():
    schema = {"propertyNames": {"pattern": "^[a-z]+$", "maxLength": 3}}
    found = _schema(schema).check({"ok": 1, "Bad": 2, "long": 3})
    assert [(problem.path, problem.key) for problem in found] == [
        (("Bad",), True),
        (("long",), True),
    ]


def test_a_key_additional_properties_refuses_is_told_once():
    schema = {
        "properties": {"a": {}},
        "additionalProperties": False,
        "propertyNames": {"enum": ["a"]},
    }
    assert len(_schema(schema).check({"b": 1})) == 1


@pytest.mark.parametrize(
    ("value", "messages"),
    [
        ({"a": 1, "b": 2}, []),
        ({"b": 2}, []),
        ({"a": 1}, ["a: needs b beside it"]),
        ({"c": "x"}, ["c: should be a number, but is the text x"]),
        ({"c": 1}, []),
    ],
)
def test_dependencies_are_key_names_or_a_schema(value, messages):
    schema = {"dependencies": {"a": ["b"], "c": {"properties": {"c": {"type": "number"}}}}}
    assert _messages(schema, value) == messages


@pytest.mark.parametrize("dependencies", [["a"], {"a": ["b", 1]}], ids=["not a map", "not names"])
def test_dependencies_that_cannot_be_read_are_refused(dependencies):
    with pytest.raises(InputError, match="dependenc"):
        _schema({"dependencies": dependencies})


def test_broken_declarative_agents_are_valid_or_not_as_jsonschema_says():
    """Microsoft's declarative agent schema says draft 4 and uses const and propertyNames;
    read as draft 7, both checkers agree on a broken agent."""
    folder = files("libre_devops_helpers.microsoft.copilot").joinpath("schemas")
    schema = json.loads(folder.joinpath("declarative-agent-1.9.json").read_text("utf-8-sig"))
    valid = {
        "version": "v1.9",
        "name": "Hunt author",
        "description": "Writes hunting queries.",
        "instructions": "Write KQL for Defender XDR.",
        "conversation_starters": [{"title": "Start", "text": "Write a hunt"}],
        "capabilities": [{"name": "WebSearch", "sites": [{"url": "https://learn.microsoft.com"}]}],
    }
    jsonschema.validate(valid, schema, cls=jsonschema.Draft7Validator)
    differ, invalid = _differ(schema, valid, 1500)
    assert differ == []
    assert 500 < invalid < 1490
