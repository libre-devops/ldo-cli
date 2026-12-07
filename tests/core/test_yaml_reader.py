"""core.yaml_reader: YAML read as YAML 1.2 reads it.

Every case in fakes/shared/yaml-read.json, which LibreDevOpsHelpers' reader meets too, and
what the cases do not reach: messages, hints and the limits.
"""

import math

import pytest

from fakes.shared_cases import cases, ids, typed_shape
from libre_devops_helpers.core import yaml_reader, yaml_text
from libre_devops_helpers.core.errors import InputError

READ = cases("yaml-read")


def _outcome(text):
    try:
        parsed = yaml_reader.parse(text)
    except yaml_reader.NotYamlError as exc:
        return {"error": {"rule": exc.rule, "line": exc.line, "column": exc.column}}
    except InputError:
        return {"error": {"rule": "empty"}}
    notes = [[note.line, note.column, note.severity, note.rule] for note in parsed.notes]
    return {"documents": parsed.documents, "notes": notes}


@pytest.mark.parametrize("case", READ, ids=ids(READ))
def test_shared_case(case):
    found = _outcome(case["text"])
    if "error" in case:
        assert found == {"error": case["error"]}
        return
    assert "error" not in found, found
    assert found["notes"] == case["notes"]
    if "written" in case:
        written = "---\n".join(yaml_text.dumps(document) for document in found["documents"])
        assert written == case["written"]
    else:
        assert typed_shape(found["documents"]) == typed_shape(case["documents"])


def _read(text):
    return yaml_reader.parse(text).documents[0]


def _refused(text):
    with pytest.raises(yaml_reader.NotYamlError) as raised:
        yaml_reader.parse(text)
    return raised.value


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("a: !!str\n", {"a": ""}),
        ("a: &x\n  b: 1\nc: *x\n", {"a": {"b": 1}, "c": {"b": 1}}),
        ("a: !!map\n  b: 1\n", {"a": {"b": 1}}),
        ("a: &x\n- 1\nb: *x\n", {"a": [1], "b": [1]}),
        ("- &x\n- *x\n", [None, None]),
        ("--- !!map\na: 1\n", {"a": 1}),
        ("a: |-2\n    x\n", {"a": "  x"}),
        ("a: |+1\n  x\n\n", {"a": " x\n\n"}),
        ("? |\n  k\n: v\n", {"k\n": "v"}),
        ("?\n  long\n  key\n: v\n", {"long key": "v"}),
        ("[&a 1, *a, !!str 2, &b , *b]\n", [1, 1, "2", None, None]),
        ("{a: &x [1], b: *x, c: !!seq [], d: !!str}\n", {"a": [1], "b": [1], "c": [], "d": ""}),
        ("[? a : b, ? c, d]\n", [{"a": "b"}, {"c": None}, "d"]),
        ("{a: {b: c}, d}\n", {"a": {"b": "c"}, "d": None}),
        ('"a\\\n\n  b"\n', "a\nb"),
        ("'a\n\n\n  b'\n", "a\n\nb"),
        ('"\\U0001F600\\x41"\n', "\U0001f600A"),
        ("%YAML 1.2 # the version\n---\n1\n", 1),
        ("--- # comment\n1\n", 1),
        ("a:   # comment\n\n\n  b\n", {"a": "b"}),
        ("a: [1,\n# comment\n2]\n", {"a": [1, 2]}),
        ("- a\n  # comment\n- b\n", ["a", "b"]),
        ("- a\n -b\n", ["a -b"]),
        (">\n\n  a\n  b\n", "\na b\n"),
        ("...\na: 1\n", {"a": 1}),
        ("? a\nb: 1\n", {"a": None, "b": 1}),
        ("a: |", {"a": ""}),
        ("a: |+\n\n", {"a": "\n"}),
        ("{a: , b: 1}\n", {"a": None, "b": 1}),
        ("[a: ]\n", [{"a": None}]),
        ("a: b # c\n  d\n", None),
    ],
    ids=lambda value: repr(value)[:40] if isinstance(value, str) else None,
)
def test_reads(text, expected):
    if expected is None and text.startswith("a: b # c"):
        # A comment ends plain text: the line after it lines up with nothing.
        assert _refused(text).rule == "not-yaml"
        return
    assert _read(text) == expected


@pytest.mark.parametrize(
    ("text", "rule"),
    [
        ("a: !<tag:example.com,2000:x> 1\n", "tag"),
        ("a: !<tag:yaml.org,2002:str 1\n", "not-yaml"),
        ("a: !!str {b: 1}\n", "tag-value"),
        ("a: !!map 1\n", "tag-value"),
        ("a: & 1\n", "not-yaml"),
        ("a: * \n", "not-yaml"),
        ('a: "\\U00110000"\n', "not-yaml"),
        ('a: "\\', "unclosed-quote"),
        ('a: "x\n---\n"\n', "unclosed-quote"),
        ("a: 'x\n...\n'\n", "unclosed-quote"),
        ('a: "x\n', "unclosed-quote"),
        ('a: "x', "unclosed-quote"),
        ("a: 'x", "unclosed-quote"),
        ("a: ?\n", "complex-key"),
        ("a: [1,\n---\n]\n", "not-yaml"),
        ("a: [1,", "not-yaml"),
        ("[a, , b]\n", "not-yaml"),
        ("[a]: b\n", "complex-key"),
        ("{[a]: b}\n", "complex-key"),
        ("{*x : b}\n", "unknown-alias"),
        ("a: &x 1\nb: {*x : c}\n", "complex-key"),
        ("a: &x 1\nb: [? *x]\n", "complex-key"),
        ("a: !<!> 1\n", "tag"),
        ("{&a b: c}\n", "complex-key"),
        ("[&a b: c]\n", "complex-key"),
        ("? [a]\n: b\n", "complex-key"),
        ("?\n: b\n", "complex-key"),
        ("a: ? b\n", "complex-key"),
        ("a: 1\n? [b]\n", "complex-key"),
        ("a: 1\n[b]: c\n", "complex-key"),
        ('"a\n b": c\n', "complex-key"),
        ("a: 'b' c\n", "not-yaml"),
        ("a: *x\n", "unknown-alias"),
        ("a: |9\n  x\n", "not-yaml"),
        ("%YAML 2.0\n---\n1\n", "directive"),
        ("%FOO\n---\n1\n", "directive"),
        ("%YAML 1.2\n1\n", "not-yaml"),
        ("a: !!int 1.5\n", "tag-value"),
        ("a: !!float abc\n", "tag-value"),
        ("a: !!bool 1\n", "tag-value"),
        ("a: !!null x\n", "tag-value"),
        ("a: ]\n", "not-yaml"),
        ("a: %x\n", "not-yaml"),
        ("[|]\n", "not-yaml"),
        ("- !!str &a &b x\n", "not-yaml"),
        ("&a\n&b x\n", "not-yaml"),
        ("a: !!str *x\n", "not-yaml"),
        ("a: !!seq\n", "tag-value"),
    ],
)
def test_refuses(text, rule):
    assert _refused(text).rule == rule


def test_an_error_says_where_and_why():
    error = _refused("a:\n  b: [1, 2\n")
    assert str(error) == "not YAML: the [ never closed by ] at line 2, column 6"
    assert (error.line, error.column, error.rule) == (2, 6, "not-yaml")
    assert isinstance(error, InputError)


def test_a_custom_tag_is_named_with_why_it_is_not_read():
    error = _refused("Name: !Sub '${AWS::StackName}-bucket'\n")
    assert str(error) == (
        "the tag !Sub at line 1, column 7: YAML 1.2's core schema has no such type"
    )
    assert "CloudFormation's !Ref" in error.hint


@pytest.mark.parametrize("text", ["?\n", "- ?\n", "[?]\n", "{? , a: 1}\n"])
def test_a_question_mark_with_no_key_points_at_itself(text):
    error = _refused(text)
    assert (error.rule, error.line, error.column) == ("complex-key", 1, text.index("?") + 1)
    assert str(error).startswith("an explicit key (?) with no key")


def test_a_tag_on_nothing_points_at_the_tag():
    error = _refused("a: !!int\nb: 1\n")
    assert (error.line, error.column) == (1, 4)
    assert str(error) == "the tag !!int on nothing at line 1, column 4: that is not a whole number"


def test_a_yaml_1_1_tag_says_so_with_no_hint():
    error = _refused("a: !!binary aGk=\n")
    assert str(error).endswith("YAML 1.1 had that type, but 1.2's core schema has not")
    assert error.hint is None


def test_a_tab_in_the_indentation_is_named_with_the_fix():
    error = _refused("a:\n  \tb: 1\n")
    assert (error.rule, error.line, error.column) == ("tab-indent", 2, 3)
    assert error.hint == "YAML indents with spaces only"


def test_a_tab_before_a_comment_or_on_an_empty_line_is_fine():
    assert _read("a: 1\n\t# a comment\n\t\nb: 2\n") == {"a": 1, "b": 2}


def test_a_control_character_is_named_by_its_code():
    error = _refused("a: \x1b[1m\n")
    assert str(error).startswith("not YAML: a control character (U+001B) at line 1, column 4")


def test_a_key_given_twice_says_where_it_was_first():
    note = yaml_reader.parse("a: 1\nb:\n  c: 2\n  c: 3\n").notes[0]
    assert (note.line, note.column, note.severity, note.rule) == (4, 3, "warning", "duplicate-key")
    assert note.message.startswith('the key "c" again (first at line 3, column 3)')


def test_a_merge_does_not_count_as_giving_a_key_twice():
    parsed = yaml_reader.parse("b: &b {x: 1}\na:\n  <<: *b\n  x: 2\n")
    assert parsed.notes == []
    assert parsed.documents[0]["a"] == {"x": 2}


def test_a_merge_of_a_list_of_anything_but_maps_is_refused():
    assert _refused("a: &a [1]\nb:\n  <<: [*a]\n").rule == "merge"


def test_line_breaks_may_be_cr():
    assert _read("a: 1\rb: |\r  x\r") == {"a": 1, "b": "x\n"}


def test_an_alias_is_the_value_it_names_not_a_copy():
    document = _read("a: &x {b: [1]}\nc: *x\n")
    assert document["c"] is document["a"]


def test_aliases_past_the_limit_are_refused(monkeypatch):
    monkeypatch.setattr(yaml_reader, "ALIAS_LIMIT", 10)
    error = _refused("a: &a [1, 2, 3]\nb: [*a, *a, *a]\n")
    assert (error.rule, error.line, error.column) == ("alias-limit", 2, 13)
    assert "YAML bomb" in error.hint


def test_an_alias_counts_how_deep_it_takes_a_document(monkeypatch):
    monkeypatch.setattr(yaml_reader, "DEPTH_LIMIT", 3)
    assert _read("a: &a [[1]]\n") == {"a": [[1]]}
    assert _refused("a: &a [[1]]\nb: [*a]\n").rule == "too-deep"


def test_an_alias_is_measured_once():
    text = "a: &a [x, y]\n" + "".join(f"k{n}: *a\n" for n in range(500))
    assert len(_read(text)) == 501


def test_core_value_types_plain_text():
    assert yaml_reader.core_value("010") == 10
    assert yaml_reader.core_value("yes") == "yes"
    assert math.isinf(yaml_reader.core_value("-.inf"))
    assert yaml_reader.core_value("") is None


def test_what_the_writer_writes_the_reader_reads_back():
    data = {
        "words": ["yes", "010", "12:30", "", " lead", "a: b", "#", "@x", "\u2028", "\x85"],
        "text": "line\n\nmore\n",
        "numbers": [0, -1, 1.5, 1e-07, 1e16, 12345678901234567890],
        "nested": [{"a": [], "b": {}}, [[None, True]]],
    }
    assert _read(yaml_text.dumps(data)) == data


# Scanning, for checking ---------------------------------------------------------------------


def _plains(text):
    return [
        (plain.text, plain.line, plain.column, plain.key) for plain in yaml_reader.scan(text).plains
    ]


def test_scan_keeps_each_plain_key_and_value_once_in_order():
    text = "on: [n, {y: 2026-09-24}]\n? off\n: &a 12:30\nq: 'yes'\nt: !!str no\nu: |\n  yes\nv:\n"
    assert _plains(text) == [
        ("on", 1, 1, True),
        ("n", 1, 6, False),
        ("y", 1, 10, True),  # a flow key, read as a value first
        ("2026-09-24", 1, 13, False),
        ("off", 2, 3, True),
        ("12:30", 3, 6, False),  # an anchor is no tag
        ("q", 4, 1, True),
        ("t", 5, 1, True),
        ("u", 6, 1, True),
        ("v", 8, 1, True),
    ]


def test_scan_gives_the_error_and_what_came_before_it():
    found = yaml_reader.scan("a: 1\na: on\nb: !Ref x\nc: yes\n")
    assert [note.rule for note in found.notes] == ["duplicate-key"]
    assert [plain.text for plain in found.plains] == ["a", "1", "a", "on", "b"]
    assert isinstance(found.error, yaml_reader.NotYamlError)
    assert (found.error.rule, found.error.line, found.error.column) == ("tag", 3, 4)
    assert found.error.detail == "the tag !Ref: YAML 1.2's core schema has no such type"
    assert str(found.error) == f"the tag !Ref at line 3, column 4: {found.error.detail[14:]}"


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("", "the input is empty"),
        ("# only this\n", "the input holds no document, only comments"),
        (
            "a: \x07\n",
            "not YAML: a control character (U+0007) at line 1, column 4: "
            "YAML allows none in a file",
        ),
    ],
)
def test_scan_gives_an_input_with_no_document_or_a_control_character_as_its_error(text, message):
    found = yaml_reader.scan(text)
    assert (found.notes, found.plains, str(found.error)) == ([], [], message)


def test_scan_reads_what_parse_reads():
    text = "a: 1\n---\n- [x, y]\n"
    assert yaml_reader.scan(text).error is None
    assert yaml_reader.parse(text).documents == [{"a": 1}, [["x", "y"]]]


# Places ------------------------------------------------------------------------------------

PLACED = """\
base: &b {retry: 3, image: x}
job:
  <<: *b
  name: build
steps:
  - one
  - [a, {k: v}, x: y]
  -
empty:
? long
: value
alias: *b
"""


@pytest.mark.parametrize(
    ("path", "key", "expected"),
    [
        ((), False, (1, 1)),
        (("base",), False, (1, 7)),  # the anchor, where the value starts
        (("base",), True, (1, 1)),
        (("base", "retry"), False, (1, 18)),
        (("job", "retry"), True, (1, 11)),  # merged in: where the map it came from has it
        (("job", "name"), False, (4, 9)),
        (("steps", 0), False, (6, 5)),
        (("steps", 0), True, (6, 5)),  # an item has no key: its own place
        (("steps", 1, 1, "k"), False, (7, 13)),
        (("steps", 1, 2, "x"), True, (7, 17)),  # a single pair in a flow list
        (("steps", 1, 2, "x"), False, (7, 20)),
        (("steps", 2), False, (8, 3)),  # an empty item: its dash
        (("empty",), False, (9, 1)),  # an empty value: its key
        (("long",), True, (10, 1)),
        (("long",), False, (11, 3)),
        (("alias", "image"), False, (1, 28)),  # an alias: where its anchor's node has it
        (("missing",), False, (1, 1)),  # not there: the nearest place that is
        (("steps", 9), False, (6, 3)),
    ],
    ids=str,
)
def test_places_give_where_each_key_and_value_was_written(path, key, expected):
    places = yaml_reader.scan(PLACED).places
    assert places is not None
    assert places.at(0, path, key=key) == expected


def test_places_start_each_document_where_its_node_does():
    found = yaml_reader.scan("--- 5\n--- \na: 1\n---\n- x\n")
    assert found.documents == [5, {"a": 1}, ["x"]]
    assert found.places is not None
    assert [found.places.at(number, ()) for number in range(3)] == [(1, 5), (3, 1), (5, 1)]
    assert found.places.at(1, ("a",)) == (3, 4)


def test_scan_gives_no_documents_or_places_with_an_error():
    found = yaml_reader.scan("a: 1\nb: [\n")
    assert (found.documents, found.places) == ([], None)
