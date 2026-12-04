import pytest

from libre_devops_helpers.core.errors import InputError, NotFoundError
from libre_devops_helpers.core.field_paths import Match, Step, display, parse, resolve

RULE = {
    "display_name": "Certutil download",
    "alert": {
        "severity": "medium",
        "mitre": [
            {"tactic": "CommandAndControl", "techniques": ["T1105"]},
            {"tactic": "Execution"},
            {"techniques": []},
        ],
    },
    "@odata.context": "https://graph.microsoft.com/v1.0/$metadata",
    "display name": "spaced",
    "empty": {},
    "none": [],
}


@pytest.mark.parametrize(
    ("path", "steps"),
    [
        ("query", (Step(key="query"),)),
        (".query", (Step(key="query"),)),
        ("alert.mitre[0].tactic", (Step("alert"), Step("mitre"), Step(index=0), Step("tactic"))),
        ("items[-1]", (Step("items"), Step(index=-1))),
        ("items[].name", (Step("items"), Step(), Step("name"))),
        ('["@odata.context"]', (Step(key="@odata.context"),)),
        ("['display name']", (Step(key="display name"),)),
        (r'["say \"hi\""]', (Step(key='say "hi"'),)),
        ("$connections.office365", (Step("$connections"), Step("office365"))),
        (".", ()),
    ],
)
def test_paths_read_as_jq_would_write_them(path, steps):
    assert parse(path) == steps


@pytest.mark.parametrize(
    ("path", "character"),
    [("a..b", 2), ("a[0]b", 5), ("a[x]", 2), ("a b", 2), ('a["b', 2), ("a.", 2), ("[", 1)],
)
def test_a_path_that_cannot_be_read_says_where(path, character):
    with pytest.raises(InputError, match=f"at character {character}$") as caught:
        parse(path)
    assert "items[0]" in (caught.value.hint or "")


def test_an_empty_path_is_refused():
    with pytest.raises(InputError, match="empty"):
        parse("")


@pytest.mark.parametrize(
    ("path", "found"),
    [
        ("alert.severity", [Match("alert.severity", "medium")]),
        ("alert.mitre[1].tactic", [Match("alert.mitre[1].tactic", "Execution")]),
        ("alert.mitre[-1]", [Match("alert.mitre[2]", {"techniques": []})]),
        (
            "alert.mitre[].tactic",
            [
                Match("alert.mitre[0].tactic", "CommandAndControl"),
                Match("alert.mitre[1].tactic", "Execution"),
            ],
        ),
        (
            "alert.mitre[].techniques[]",
            [Match("alert.mitre[0].techniques[0]", "T1105")],
        ),
        ('["@odata.context"]', [Match('["@odata.context"]', RULE["@odata.context"])]),
        ("['display name']", [Match('["display name"]', "spaced")]),
        (".", [Match(".", RULE)]),
    ],
)
def test_resolve_finds_each_value_and_names_where_it_was(path, found):
    assert resolve(RULE, parse(path)) == found


def test_every_on_an_object_takes_each_value():
    assert resolve({"a": 1, "b.c": 2}, parse("[]")) == [Match("a", 1), Match('["b.c"]', 2)]


@pytest.mark.parametrize(
    ("path", "message", "hint"),
    [
        ("qurey", "nothing at qurey", "the document is an object with: display_name, alert,"),
        ("alert.mitre[3]", "nothing at alert.mitre[3]", "alert.mitre is a list of 3: [0] to [2]"),
        ("alert.severity.x", "nothing at alert.severity.x", "a string, with no keys or items"),
        ("alert.mitre[].nope", "nothing at alert.mitre[].nope", "alert.mitre[0] is an object"),
        ("empty.x", "nothing at empty.x", "empty is an empty object"),
        ("none[0]", "nothing at none[0]", "none is an empty list"),
    ],
)
def test_nothing_found_says_what_is_there_instead(path, message, hint):
    with pytest.raises(NotFoundError) as caught:
        resolve(RULE, parse(path))
    assert str(caught.value) == message
    assert hint in (caught.value.hint or "")


def test_a_big_object_names_some_of_its_keys():
    with pytest.raises(NotFoundError) as caught:
        resolve({f"k{n}": n for n in range(25)}, parse("missing"))
    assert (caught.value.hint or "").endswith("k19 and 5 more")


@pytest.mark.parametrize(
    ("value", "kind"), [(None, "null"), (True, "true or false"), (3, "a number")]
)
def test_the_hint_names_a_scalar_kind(value, kind):
    with pytest.raises(NotFoundError) as caught:
        resolve({"a": value}, parse("a.b"))
    assert f"a is {kind}" in (caught.value.hint or "")


def test_display_writes_a_path_parse_reads_back():
    for path in ("alert.mitre[].tactic", 'a["b.c"][-1]', '["say \\"hi\\""]', "."):
        assert parse(display(parse(path))) == parse(path)
