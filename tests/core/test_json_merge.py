import copy

import pytest

from fakes.shared_cases import cases, ids, shape
from libre_devops_helpers.core import json_merge
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.core.json_merge import Change, Lists, StrictMergeError, merge, same

CASES = cases("merge")
# What each error a case names is, here; Merge-LdoJson has its own table.
ERRORS = {
    "nothing-to-merge": "there is nothing to merge",
    "lists-with-patch": "a merge patch always replaces lists",
    "bad-lists": "cannot merge lists by",
}


def _run(case):
    lists = Lists.parse(case["lists"]) if "lists" in case else None
    return merge(
        case["documents"],
        patch=case["mode"] == "patch",
        lists=lists,
        strict=case.get("strict", False),
    )


def _as_case(change: Change):
    return {
        "path": change.path,
        "change": change.kind,
        "from": change.before,
        "to": change.after,
        "document": change.document,
    }


@pytest.mark.parametrize("case", CASES, ids=ids(CASES))
def test_each_shared_case(case):
    if case.get("error") == "strict":
        with pytest.raises(StrictMergeError) as raised:
            _run(case)
        assert [change.path for change in raised.value.unknown] == case["unknown"]
        return
    if "error" in case:
        with pytest.raises(InputError, match=ERRORS[case["error"]]):
            _run(case)
        return
    merged = _run(case)
    assert shape(merged.document) == shape(case["result"])
    if "changes" in case:
        assert shape([_as_case(c) for c in merged.changes]) == shape(case["changes"])


def test_the_shared_cases_are_well_formed():
    names = [case["name"] for case in CASES]
    assert len(names) == len(set(names))
    for case in CASES:
        assert case["mode"] in ("deep", "patch"), case["name"]
        assert ("result" in case) != ("error" in case), case["name"]
        assert case.get("error") in (None, "strict", *ERRORS), case["name"]
        assert ("unknown" in case) == (case.get("error") == "strict"), case["name"]
    assert sum(case["name"].startswith("rfc7396-") for case in CASES) == 15


def test_the_documents_given_are_not_changed():
    documents = [
        {"a": {"b": 1, "l": [{"k": 1, "v": 1}]}, "z": 0},
        {"a": {"b": None, "l": [{"k": 1, "v": 2}]}, "z": None, "n": {"x": None}},
    ]
    before = copy.deepcopy(documents)
    merge(documents, lists=Lists.parse("by-key=k"))
    merge(documents, patch=True)
    assert documents == before


def test_an_equal_value_keeps_the_base_spelling_of_it():
    assert merge([{"a": 1}, {"a": 1.0}]).document["a"].__class__ is int
    assert merge([{"a": [1, 2]}, {"a": [1.0, 2.0]}]).document == {"a": [1, 2]}


@pytest.mark.parametrize(
    ("text", "lists"),
    [
        ("replace", Lists()),
        ("append", Lists("append")),
        ("unique", Lists("unique")),
        ("by-key=name", Lists("by-key", "name")),
        ("by-key=@id", Lists("by-key", "@id")),
    ],
)
def test_list_modes_as_typed(text, lists):
    assert Lists.parse(text) == lists


@pytest.mark.parametrize("text", ["", "append=x", "by-key=a.b", "by-key=a b", "by-key=x\n", "by"])
def test_list_modes_that_are_not(text):
    with pytest.raises(InputError, match="cannot merge lists by") as raised:
        Lists.parse(text)
    assert "by-key=FIELD" in (raised.value.hint or "")


@pytest.mark.parametrize(("mode", "key"), [("sideways", None), ("by-key", None), ("append", "x")])
def test_a_list_mode_built_by_hand_wrongly_is_the_caller_s_mistake(mode, key):
    with pytest.raises(ValueError, match="no list mode"):
        Lists(mode, key)


def test_strict_says_which_keys_and_which_documents():
    with pytest.raises(StrictMergeError) as raised:
        merge([{"frequency": 1}, {"frequncy": 2}, {"x": {"y": 1}}], strict=True)
    error = raised.value
    assert (
        str(error)
        == "2 key(s) the documents before had not got: frequncy (document 2), x (document 3)"
    )
    assert "spelling" in (error.hint or "")
    assert [change.kind for change in error.unknown] == ["added", "added"]


def test_strict_counts_a_deletion_of_nothing_as_unknown():
    with pytest.raises(StrictMergeError) as raised:
        merge([{"a": 1}, {"b": None}], patch=True, strict=True)
    assert raised.value.unknown == [Change("b", "removed", None, None, 2)]


def test_without_strict_the_same_keys_are_changes():
    merged = merge([{"frequency": 1}, {"frequncy": 2}])
    assert merged.document == {"frequency": 1, "frequncy": 2}
    assert merged.changes == [Change("frequncy", "added", None, 2, 2)]


def test_a_list_at_the_top_merges_by_key():
    merged = merge([[{"n": 1}], [{"n": 1, "v": 2}, {"n": 3}]], lists=Lists.parse("by-key=n"))
    assert merged.document == [{"n": 1, "v": 2}, {"n": 3}]
    assert [change.path for change in merged.changes] == ["[0].v", "[1]"]


@pytest.mark.parametrize(
    ("left", "right", "equal"),
    [
        (1, 1.0, True),
        (True, 1, False),
        (False, 0, False),
        (None, None, True),
        ("1", 1, False),
        ({"a": 1, "b": 2}, {"b": 2, "a": 1}, True),
        ({"a": 1}, {"a": 1, "b": 2}, False),
        ([1, 2], [2, 1], False),
        ([1, [2.0]], [1.0, [2]], True),
        ([1], {"0": 1}, False),
    ],
)
def test_same_is_json_equality(left, right, equal):
    assert same(left, right) is equal
    assert same(right, left) is equal


def test_the_module_says_where_its_contract_is():
    assert "shared/merge.json" in (json_merge.__doc__ or "")
