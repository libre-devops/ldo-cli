import json

import pytest

from libre_devops_helpers.core import json_schema, json_text
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.core.json_text import NotJsonError, check, expand, parse


def _rules(notes):
    return [(note.line, note.column, note.rule) for note in notes]


# Strict reading ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "documents"),
    [
        ('{"a": 1}', [{"a": 1}]),
        ('{"a": 1}\n\n{"b": [1, 2]}\n', [{"a": 1}, {"b": [1, 2]}]),
        ('{\n  "a": 1\n}\n{\n  "b": 2\n}', [{"a": 1}, {"b": 2}]),
        ("1\n2\n", [1, 2]),
        ('\ufeff{"bom": true}', [{"bom": True}]),
        ('"text"', ["text"]),
    ],
    ids=["one", "json-lines", "pretty-back-to-back", "scalars", "bom", "a-string"],
)
def test_json_and_documents_on_lines_of_their_own_read_strictly(text, documents):
    parsed = parse(text)
    assert parsed.documents == documents
    assert parsed.notes == []


@pytest.mark.parametrize(
    ("text", "message", "repairable"),
    [
        ('{\n  // why\n  "a": 1\n}', "at line 2, column 3", ("comment",)),
        # Python 3.13 points at the comma, 3.11 at the bracket: the line is enough.
        ('{"a": [1, 2,]}', "at line 1", ("trailing-comma",)),
        ("{'a': 1}", "at line 1, column 2", ("single-quote",)),
        ('{a: 1, "b": True}', "at line 1, column 2", ("bare-key", "literal")),
        ('{"a": NaN}', "NaN at line 1, column 7, which JSON cannot hold", ("non-finite",)),
        ('{"a": -Infinity}', "-Infinity at line 1, column 7", ("non-finite",)),
        ('{"a": 1}{"b": 2}', "a second document starts at line 1, column 9", ("run-together",)),
        ('{"a": 1,,}', "at line 1, column 9", ("trailing-comma",)),
    ],
    ids=["comment", "comma", "quote", "key-and-literal", "nan", "infinity", "together", "hopeless"],
)
def test_strict_reading_says_where_it_broke_and_what_repairing_would_fix(text, message, repairable):
    with pytest.raises(NotJsonError) as caught:
        parse(text)
    assert str(caught.value).startswith("not JSON: ")
    assert message in str(caught.value)
    assert caught.value.repairable == repairable
    # Repairing two commas in a row drops one: it helps, but does not give JSON.
    assert caught.value.complete == ("1,," not in text)


def test_json_nested_too_deep_is_an_error_and_not_a_crash():
    deep = "[" * 200_000 + "]" * 200_000
    for repair in (False, True):
        with pytest.raises(json_text.NotJsonError, match="Nested too deep to read"):
            json_text.parse(deep, repair=repair)
    assert [note.rule for note in json_text.check(deep)] == ["not-json"]


@pytest.mark.parametrize("text", [" \n", "\ufeff  ", ""])
def test_nothing_to_read_is_its_own_error(text):
    with pytest.raises(InputError, match="the input is empty"):
        parse(text)


def test_a_duplicate_key_is_read_as_the_last_and_warned_of_where_it_is():
    parsed = parse('{\n  "a": 1,\n  "a": 2,\n  "A": 3\n}')
    assert parsed.documents == [{"a": 2, "A": 3}]
    assert _rules(parsed.notes) == [(3, 3, "duplicate-key")]
    assert "first at line 2, column 3" in parsed.notes[0].message
    assert parsed.notes[0].severity == "warning"


# Repairing ---------------------------------------------------------------------------------

MESSY = """{
  // a comment
  name: 'Ana \\'A\\' "Analyst"',  /* block
  comment */ 'active': True,
  "manager": None, "score": NaN, "floor": -Infinity, "gone": undefined,
  "tags": ['a', "b",],
}{"next": false}
"""


def test_repairing_fixes_what_people_paste_and_notes_each_fix_where_it_was():
    parsed = parse(MESSY, repair=True)
    assert parsed.documents == [
        {
            "name": "Ana 'A' \"Analyst\"",
            "active": True,
            "manager": None,
            "score": None,
            "floor": None,
            "gone": None,
            "tags": ["a", "b"],
        },
        {"next": False},
    ]
    assert _rules(parsed.notes) == [
        (2, 3, "comment"),
        (3, 3, "bare-key"),
        (3, 9, "single-quote"),
        (3, 33, "comment"),
        (4, 14, "single-quote"),
        (4, 24, "literal"),
        (5, 14, "literal"),
        (5, 29, "non-finite"),
        (5, 43, "non-finite"),
        (5, 62, "literal"),
        (6, 12, "single-quote"),
        (6, 20, "trailing-comma"),
        (6, 22, "trailing-comma"),
        (7, 2, "run-together"),
    ]
    assert {note.severity for note in parsed.notes} == {"fixed"}
    assert "True became true" in [note.message for note in parsed.notes]


def test_repairing_leaves_alone_what_only_looks_like_a_problem_inside_strings():
    text = '{"url": "https://example.com/a,b", "say": "True // NaN, \'x\'", "n": -0.5e3}'
    parsed = parse(text, repair=True)
    assert parsed.documents == [json.loads(text)]
    assert parsed.notes == []


def test_single_quoted_escapes_read_as_javascript_does():
    parsed = parse(r"['tab\there', 'quote\'s', 'unknown \q', 'slash \\ end']", repair=True)
    assert parsed.documents == [["tab\there", "quote's", "unknown q", "slash \\ end"]]


def test_a_comment_between_two_values_does_not_join_them():
    with pytest.raises(NotJsonError, match="even repaired"):
        parse("[1/**/2]", repair=True)


def test_what_repairing_cannot_fix_is_reported_where_it_was_in_the_text_as_given():
    with pytest.raises(NotJsonError) as caught:
        parse("{\n  // fine\n  'a': 1,\n  b: oops\n}", repair=True)
    assert str(caught.value) == "not JSON, even repaired: Expecting value at line 4, column 6"
    assert caught.value.repairable == ()


def test_a_repaired_duplicate_key_is_still_warned_of():
    parsed = parse("{a: 1, a: 2}", repair=True)
    assert parsed.documents == [{"a": 2}]
    assert [note.rule for note in parsed.notes] == ["bare-key", "bare-key", "duplicate-key"]


def test_the_repairable_rules_each_have_words_for_a_hint():
    assert set(json_text.REPAIRABLE) == {
        "comment",
        "trailing-comma",
        "single-quote",
        "bare-key",
        "literal",
        "non-finite",
        "run-together",
    }


# Checking ----------------------------------------------------------------------------------


def test_clean_json_has_nothing_to_check():
    assert check('{"a": [1, 2], "b": {"c": null}}\n{"d": 1}') == []


def test_check_finds_what_stops_it_being_json_and_what_readers_lose_in_order():
    text = '\ufeff{\n  \'a\': 1, // why\n  "a": 2, "A": 3,\n  "n": NaN,\n  "x": oops\n}'
    notes = check(text)
    assert _rules(notes) == [
        (1, 1, "byte-order-mark"),
        (2, 3, "single-quote"),
        (2, 11, "comment"),
        (3, 3, "duplicate-key"),
        (3, 11, "case-only-key"),
        (4, 8, "non-finite"),
        (5, 8, "not-json"),
    ]
    severities = {note.rule: note.severity for note in notes}
    assert severities["byte-order-mark"] == "warning"
    assert severities["case-only-key"] == "warning"
    assert severities["comment"] == "error"
    assert severities["not-json"] == "error"
    assert "PowerShell" in notes[4].message


def test_keys_in_different_objects_or_in_arrays_are_not_duplicates():
    text = '{"a": {"x": 1}, "b": {"x": 2}, "c": [{"x": 3}, {"x": 4}], "d": ["x", "x"]}'
    assert check(text) == []


def test_an_empty_text_is_an_error_to_check():
    assert _rules(check("  ")) == [(1, 1, "not-json")]


def test_a_schema_checks_each_document_of_valid_json_placing_each_problem():
    schema = json_schema.Schema({"items": {"type": "object", "required": ["id"]}}, "s.json")
    text = '[\n  {},\n  {"id": 1, "x": [[], {"y": {}}]},\n  5\n]\n"top"\n'
    assert _rules(check(text, schema)) == [(2, 3, "schema-required"), (4, 3, "schema-type")]
    assert _rules(check("[{},]", schema)) == [(1, 4, "trailing-comma")]


def test_unbalanced_brackets_are_not_json_and_do_not_upset_the_walk():
    assert [note.rule for note in check('{"a": 1}}')] == ["not-json"]
    assert [note.rule for note in check("]")] == ["not-json"]


# Expanding ---------------------------------------------------------------------------------


def test_expand_unpacks_json_held_in_strings_however_deep():
    inner = json.dumps({"actions": {"Compose": {"inputs": json.dumps([1, 2])}}})
    data = {"properties": {"definition": inner, "expression": "[concat('a', 'b')]"}}
    expanded, count = expand(data)
    assert count == 2
    assert expanded["properties"]["definition"]["actions"]["Compose"]["inputs"] == [1, 2]
    assert expanded["properties"]["expression"] == "[concat('a', 'b')]"


@pytest.mark.parametrize("text", ["plain", "{not json}", '"quoted"', "  ", "[NaN]", "12"])
def test_expand_leaves_other_strings_alone(text):
    assert expand({"a": text}) == ({"a": text}, 0)


def test_stray_words_are_not_taken_for_documents_run_together():
    with pytest.raises(NotJsonError) as caught:
        parse('{"a": 1}\nnot json\n')
    assert caught.value.repairable == ()
    assert [note.rule for note in check('{"a": 1}\nnot json\n')] == ["not-json"]
    assert [note.rule for note in check("true false")] == ["run-together"]


def test_places_finds_each_key_and_value_by_its_path():
    places = json_text.Places('\ufeff{\n  "a": [1, {"b": true}]\n}\n{"c": 2}')
    assert places.at(()) == (1, 1)
    assert places.at(("a",)) == (2, 8)
    assert places.at(("a",), key=True) == (2, 3)
    assert places.at(("a", 1)) == places.at(("a", 1), key=True) == (2, 12)
    assert places.at(("a", 1, "b")) == (2, 18)
    assert places.at(("c",), document=1) == (4, 7)
    with pytest.raises(KeyError):
        places.at(("missing",))
