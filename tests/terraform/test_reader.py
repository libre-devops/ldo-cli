"""The shared cases for reading Terraform's language, and the places the proof needs."""

import pytest

from fakes.shared_cases import cases, ids
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.terraform.reader import UnreadableError, Value, read

READ = cases("tfpolicy-read")
READABLE = [case for case in READ if "error" not in case]
BROKEN = [case for case in READ if "error" in case]


def shape(body):
    """A body as the cases write it."""
    return {
        "attributes": {name: value.text for name, value in body.attributes.items()},
        "blocks": [
            {"type": block.type, "labels": list(block.labels), "line": block.line, **shape(block)}
            for block in body.blocks
        ],
    }


def values(body, path=()):
    """Every value in a body, however deep, by the way to it."""
    for name, value in body.attributes.items():
        yield (*path, name), value
    for number, block in enumerate(body.blocks):
        yield from values(block, (*path, number))


@pytest.mark.parametrize("case", READABLE, ids=ids(READABLE))
def test_reading(case):
    assert shape(read(case["text"])) == {
        "attributes": case["attributes"],
        "blocks": case["blocks"],
    }


@pytest.mark.parametrize("case", BROKEN, ids=ids(BROKEN))
def test_what_cannot_be_read_is_refused_with_its_line(case):
    with pytest.raises(UnreadableError) as raised:
        read(case["text"])
    assert str(raised.value) == case["error"]
    assert f"line {raised.value.line}: {raised.value.reason}" == case["error"]
    assert isinstance(raised.value, InputError)


@pytest.mark.parametrize("case", READABLE, ids=ids(READABLE))
def test_a_value_can_be_changed_where_it_is_with_nothing_else(case):
    text = case["text"]
    before = dict(values(read(text)))
    for path, value in before.items():
        assert text[value.start : value.end] == value.text
        assert value.line == text.count("\n", 0, value.start) + 1
        changed = dict(values(read(text[: value.start] + "true" + text[value.end :])))
        assert {way: found.text for way, found in changed.items()} == {
            way: "true" if way == path else found.text for way, found in before.items()
        }


def test_only_a_line_feed_ends_a_comment():
    body = read("a = 1 # one\rb = 2\nc = 3 // three\r\nd = 4 # four\r\n")
    assert {name: value.text for name, value in body.attributes.items()} == {
        "a": "1",
        "c": "3",
        "d": "4",
    }


def test_a_value_is_known_without_the_comments_in_it():
    text = 'targets = [ # one\n  "a#b", /* "c", */ "d", // "e"\n] # more\nplain = 1\n'
    found = read(text).attributes
    assert found["targets"].text == text[10 : text.index(" # more")]
    assert found["targets"].bare == '[ \n  "a#b",  "d", \n]'
    assert found["plain"].bare == found["plain"].text == "1"


@pytest.mark.parametrize(
    "text",
    [
        'x = { version = "1" }',
        'x = { "version" = "1" }',
        'x = { version : "1" }',
        'x = {\n  "version": "1"\n}',
        'x = { min_version = "0", version = "1" }',
        'x = {\n  # version = "0"\n  version = "1"\n}',
    ],
)
def test_an_object_gives_the_string_of_a_key(text):
    value = read(text).attributes["x"]
    assert value.string("version") == "1"
    assert value.string("ersion") is None
    assert value.string("source") is None


def test_blocks_are_found_by_type_or_all_of_them_however_deep():
    body = read("a {\n  b {\n    b {}\n  }\n}\nb {}\nc {}\n")
    assert [block.type for block in body.of("a", "c")] == ["a", "c"]
    assert len(body.of("b")) == 1
    assert sorted((block.line, block.type) for block in body.all_blocks()) == [
        (1, "a"),
        (2, "b"),
        (3, "b"),
        (6, "b"),
        (7, "c"),
    ]


@pytest.mark.parametrize(
    ("text", "error"),
    [
        ('a "b\n" {}\n', "line 1: a string is not closed"),
        ("a {\n  x = [\n    1,\n", "line 2: a bracket is not closed"),
        ('a {\n  x = "1', "line 2: a string is not closed"),
        ("a\n", "line 1: 'a' is followed by neither '=' nor '{'"),
        ("a", "line 1: 'a' has no value"),
    ],
)
def test_what_else_cannot_be_read(text, error):
    with pytest.raises(UnreadableError) as raised:
        read(text)
    assert str(raised.value) == error


def test_a_block_goes_by_its_last_label_or_its_type():
    body = read('policy {}\nresource_policy "widget" "big" {}\nlocals bare {}\n')
    assert [block.name for block in body.blocks] == ["policy", "big", "bare"]


def test_a_text_nested_deeper_than_python_recurses_is_read():
    deep = 5000
    body = read("a {\n" * deep + "x = " + "(" * deep + "1" + ")" * deep + "\n" + "}\n" * deep)
    assert len(body.all_blocks()) == deep
    assert read("").blocks == ()
    assert Value("1", 0, 1, 1, "1").string("x") is None
