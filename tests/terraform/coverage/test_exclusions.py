import pytest

from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.terraform.coverage import FILE, read_exclusions


def written(folder, text):
    (folder / FILE).write_text(text, encoding="utf-8")
    return folder


def test_a_folder_without_the_file_excludes_nothing(tmp_path):
    assert FILE == ".schema-coverage.yaml"
    assert read_exclusions(tmp_path) == {}


@pytest.mark.parametrize(
    "text", ["", "# Nothing yet.\n", "exclusions: []\n", "exclusions:\n", "other: 1\n", "- a\n"]
)
def test_a_file_that_lists_nothing_excludes_nothing(tmp_path, text):
    assert read_exclusions(written(tmp_path, text)) == {}


def test_each_path_comes_with_its_reason(tmp_path):
    text = (
        "\ufeff# Gaps left on purpose.\n"
        "exclusions:\n"
        "  - path: example_bucket.region\n"
        "    reason: The provider's own.\n"
        "  - reason: >-\n"
        "      Rules are their own module,\n"
        "      used beside this one.\n"
        "    path: example_bucket.rule\n"
        "    owner: platform\n"
    )
    assert read_exclusions(written(tmp_path, text)) == {
        "example_bucket.region": "The provider's own.",
        "example_bucket.rule": "Rules are their own module, used beside this one.",
    }


def test_a_path_given_twice_keeps_its_last_reason(tmp_path):
    text = "exclusions:\n  - {path: a.b, reason: first}\n  - {path: a.b, reason: second}\n"
    assert read_exclusions(written(tmp_path, text)) == {"a.b": "second"}


ENTRIES = [
    "path: a.b",
    "reason: why",
    "{path: a.b, reason: ''}",
    "{path: '', reason: why}",
    "{path: 12, reason: why}",
    "{path: a.b, reason: [why]}",
    "a.b",
    "[a.b, why]",
]


@pytest.mark.parametrize("entry", ENTRIES)
def test_an_entry_needs_a_path_and_a_reason(tmp_path, entry):
    with pytest.raises(InputError, match="every exclusion needs a path and a reason") as caught:
        read_exclusions(written(tmp_path, f"exclusions:\n  - {entry}\n"))
    assert str(tmp_path / FILE) in str(caught.value)
    assert "a path" in caught.value.hint


def test_exclusions_have_to_be_a_list(tmp_path):
    with pytest.raises(InputError, match="exclusions is not a list"):
        read_exclusions(written(tmp_path, "exclusions: none\n"))


def test_a_file_that_is_not_yaml_says_where(tmp_path):
    with pytest.raises(InputError, match=r"not YAML.*line 2"):
        read_exclusions(written(tmp_path, "exclusions:\n  - path: [a.b\n"))


def test_a_file_that_is_not_text_cannot_be_read(tmp_path):
    (tmp_path / FILE).write_bytes(b"exclusions: \xff\n")
    with pytest.raises(InputError, match="cannot read"):
        read_exclusions(tmp_path)
