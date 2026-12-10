"""microsoft.detections.exclusions: what a rule should not alert on, read, checked and
applied to its query.

Every case in fakes/shared/detection-exclusions.json, which the Terraform module meets too,
appending the same line at deploy; and what only files on disk show.
"""

import json
from datetime import date
from pathlib import Path

import pytest

from fakes.shared_cases import FOLDER, cases, ids
from libre_devops_helpers.microsoft.detections import exclusions

SHARED = json.loads((FOLDER / "detection-exclusions.json").read_text("utf-8"))
CASES = cases("detection-exclusions")
TODAY = date(2027, 1, 15)


def _load(tmp_path, text, name="exclusions.yaml"):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return exclusions.read([path])


def _rows(found):
    return [[note.line, note.column, note.severity, note.message] for _path, note in found]


@pytest.mark.parametrize("case", CASES, ids=ids(CASES))
def test_shared_case(case, tmp_path):
    loaded = _load(tmp_path, json.dumps({"exclusions": case["exclusions"]}))
    assert loaded.notes == []
    today = date.fromisoformat(case["today"])
    deployed = {}
    for item in case["rules"]:
        spec = item["rule"]
        names = exclusions.rule_names(Path(item["file"]), spec)
        line = exclusions.where(names, exclusions.entity_columns(spec), loaded.exclusions, today)
        deployed[names[0]] = exclusions.apply(spec["query"], line)
    assert deployed == case["queries"]
    # Every case is one check finds nothing wrong with, but an exclusion's date.
    rules = [(Path(item["file"]), item["rule"]) for item in case["rules"]]
    found = exclusions.check(loaded, rules, today)
    assert [note.message for _path, note in found if "expire" not in note.message] == []


def test_the_kinds_are_the_shared_files():
    assert list(exclusions.KINDS) == SHARED["kinds"]


ENTRY = """\
exclusions:
  - kind: accounts
    values: [svc-backup@contoso.com]
    rules: [group-added]
    reason: The backup service.
    expires: 2027-06-30
"""


def test_an_entry_is_read_with_where_each_part_was_written(tmp_path):
    loaded = _load(tmp_path, ENTRY + "    ticket: CHG1\n    columns: [AccountUpn]\n")
    (exclusion,) = loaded.exclusions
    assert exclusion.kind == "accounts"
    assert exclusion.values == ("svc-backup@contoso.com",)
    assert exclusion.expires == date(2027, 6, 30)
    assert (exclusion.ticket, exclusion.columns) == ("CHG1", ("AccountUpn",))
    assert exclusion.at("expires") == (6, 14)
    assert exclusion.at("rules.0") == (4, 13)
    assert exclusion.at("nowhere") == (2, 5)
    assert loaded.files == 1


BROKEN = """\
exclusions:
  - kind: acounts
    values: [x, 12, "two\\nlines", ""]
    rules: ["*", group-added]
    reason: ""
    expires: 2026-02-30
    owner: me
    columns: [Bad Name]
  - kind: hosts
  - just a value
  - kind: urls
    values: []
    rules: [a]
    reason: [not, text]
    expires: 20270101
version: 2
"""


def test_each_problem_in_an_entry_is_placed_and_the_entry_left_out(tmp_path):
    loaded = _load(tmp_path, BROKEN)
    assert loaded.exclusions == []
    assert _rows(loaded.notes) == [
        [
            16,
            1,
            "error",
            "unknown key version: write exclusions: followed by a list of entries, "
            "each with kind, values, rules, reason, expires",
        ],
        [2, 11, "error", "acounts is not an entity mapping group: did you mean accounts?"],
        [3, 17, "error", "each of values is text, and not empty: quote a number"],
        [3, 21, "error", "each of values is one line"],
        [3, 35, "error", "each of values is text, and not empty: quote a number"],
        [4, 12, "error", '"*" means every rule: write it alone'],
        [5, 13, "error", "reason is text, and not empty"],
        [6, 14, "error", "expires is a date, such as 2027-03-31, not '2026-02-30'"],
        [
            7,
            5,
            "error",
            "unknown key owner: an exclusion has kind, values, rules, reason, "
            "expires, ticket, columns",
        ],
        [8, 15, "error", "Bad Name is not a column name"],
        [9, 5, "error", "the exclusion has no values"],
        [9, 5, "error", "the exclusion has no rules"],
        [9, 5, "error", "the exclusion has no reason"],
        [9, 5, "error", "the exclusion has no expires"],
        [
            10,
            5,
            "error",
            "an exclusion is a mapping: write exclusions: followed by a list of "
            "entries, each with kind, values, rules, reason, expires",
        ],
        [12, 13, "error", "values is a list, and not empty"],
        [14, 13, "error", "reason is text, and not empty"],
        [15, 14, "error", "expires is a date, such as 2027-03-31, not 20270101"],
    ]
    assert loaded.errors == loaded.notes


def test_an_entry_with_no_kind_says_so(tmp_path):
    loaded = _load(tmp_path, ENTRY.replace("  - kind: accounts\n    values", "  - values"))
    assert _rows(loaded.notes) == [[2, 5, "error", "the exclusion has no kind"]]


def test_a_kind_or_date_left_empty_says_so(tmp_path):
    text = ENTRY.replace("kind: accounts", "kind:").replace("expires: 2027-06-30", "expires:")
    rows = _rows(_load(tmp_path, text).notes)
    assert [row[3][:40] for row in rows] == [
        "kind is an entity mapping group, one of ",
        "expires is a date, such as 2027-03-31, n",
    ]
    assert rows[1][3].endswith("not None")


def test_a_bad_column_is_placed_at_its_own_item_past_one_left_out(tmp_path):
    text = ENTRY + "    columns: [1, Bad Name]\n"
    rows = _rows(_load(tmp_path, text).notes)
    assert [row[3] for row in rows] == [
        "each of columns is text, and not empty: quote a number",
        "Bad Name is not a column name",
    ]
    assert rows[1][1] == rows[0][1] + 3


def test_a_kind_with_no_near_name_lists_them_all(tmp_path):
    loaded = _load(tmp_path, ENTRY.replace("kind: accounts", "kind: zzzzzz"))
    (row,) = _rows(loaded.notes)
    assert row[3].startswith("zzzzzz is not an entity mapping group (one of accounts, ")


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("a: [", "not YAML"),
        ("[1, 2]", "no exclusions: write exclusions: followed by a list"),
        ("exclusions: {}", "no exclusions:"),
        ("", "the input is empty"),
    ],
    ids=["not-yaml", "a-list", "not-a-list", "empty"],
)
def test_a_file_that_is_not_one_of_exclusions_is_one_problem(tmp_path, text, message):
    loaded = _load(tmp_path, text)
    (row,) = _rows(loaded.notes)
    assert message in row[3]


@pytest.mark.parametrize(
    ("written", "notes"),
    [
        (
            "values: [yes, 'yes', \"on\", Off]",
            [
                [3, 14, "error", "yes is true to Terraform's yamldecode, not text: quote it"],
                [3, 32, "error", "Off is false to Terraform's yamldecode, not text: quote it"],
            ],
        ),
        (
            "values:\n      - n\n      - nobody@contoso.com",
            [[4, 9, "error", "n is false to Terraform's yamldecode, not text: quote it"]],
        ),
        (
            "values: [svc-backup@contoso.com]\n    columns: [ON]",
            [[4, 15, "error", "ON is true to Terraform's yamldecode, not text: quote it"]],
        ),
        ("values: [yEs, 'no', True-ish]", []),
    ],
    ids=["flow", "block", "columns", "text-to-both"],
)
def test_a_word_terraform_reads_as_true_or_false_is_to_be_quoted(tmp_path, written, notes):
    # The module is given true or false by yamldecode, and refuses it.
    loaded = _load(tmp_path, ENTRY.replace("values: [svc-backup@contoso.com]", written))
    assert _rows(loaded.notes) == notes
    assert len(loaded.exclusions) == (0 if notes else 1)


def test_a_second_document_is_refused_as_terraform_refuses_the_file(tmp_path):
    loaded = _load(tmp_path, ENTRY + "---\n" + ENTRY)
    assert loaded.exclusions == []
    assert _rows(loaded.notes) == [
        [
            8,
            1,
            "error",
            "an exclusions file holds one document, and Terraform refuses a second: move its "
            "entries into the list above, or a file of their own",
        ]
    ]


def test_a_file_that_cannot_be_read_is_one_problem(tmp_path):
    path = tmp_path / "binary.yaml"
    path.write_bytes(b"\xff\xfe\x00bad")
    (row,) = _rows(exclusions.read([path]).notes)
    assert row[:3] == [1, 1, "error"]


def test_a_yaml_error_without_a_place_is_placed_at_the_start():
    note = exclusions._yaml_note(None)
    assert (note.line, note.column, note.message) == (1, 1, "the input is empty")


@pytest.mark.parametrize(
    ("spec", "names"),
    [
        ({}, ("group-added",)),
        ({"id": "custom-id"}, ("custom-id", "group-added")),
        ({"id": 4021}, ("4021", "group-added")),
        ({"id": "group-added"}, ("group-added",)),
        ({"id": True}, ("group-added",)),
        ({"id": "  "}, ("group-added",)),
    ],
    ids=["none", "text", "number", "same", "boolean", "blank"],
)
def test_a_rule_is_named_by_its_id_and_its_file_name(spec, names):
    assert exclusions.rule_names(Path("identity", "group-added.yaml"), spec) == names


def test_entity_columns_are_read_by_kind_once_each_in_order():
    spec = {
        "alert": {
            "entity_mappings": {
                "accounts": [{"upn_column": "B", "name_column": "A"}, {"upn_column": "B"}],
                "hosts": "not a list",
                "ips": [{"address_column": ""}, {"address_column": 7}, {"scope": "x"}],
            }
        }
    }
    assert exclusions.entity_columns(spec) == {"accounts": ["B", "A"]}
    assert exclusions.entity_columns({}) == {}


RULES = [
    (
        Path("rules", "identity", "group-added.yaml"),
        {
            "alert": {
                "entity_mappings": {
                    "accounts": [{"upn_column": "TargetAccountUpn"}, {"name_column": "AccountName"}]
                }
            }
        },
    ),
    (
        Path("rules", "network", "rdp.yaml"),
        {
            "id": "remote-desktop",
            "alert": {"entity_mappings": {"hosts": [{"name_column": "DeviceName"}]}},
        },
    ),
]


def _checked(tmp_path, text, today=TODAY):
    loaded = _load(tmp_path, text)
    assert loaded.notes == []
    return _rows(exclusions.check(loaded, RULES, today))


def test_an_exclusion_that_applies_is_fine(tmp_path):
    assert _checked(tmp_path, ENTRY) == []


@pytest.mark.parametrize(
    ("expires", "row"),
    [
        (
            "2027-01-14",
            [
                6,
                14,
                "error",
                "expired on 2027-01-14, so it is not applied: renew it "
                "with a new date and reason, or delete it",
            ],
        ),
        (
            "2027-01-15",
            [6, 14, "warning", "expires today, on 2027-01-15: renew it, or let it lapse"],
        ),
        (
            "2027-02-14",
            [6, 14, "warning", "expires in 30 day(s), on 2027-02-14: renew it, or let it lapse"],
        ),
    ],
    ids=["expired", "today", "within-30-days"],
)
def test_an_exclusion_near_or_past_its_date(tmp_path, expires, row):
    assert _checked(tmp_path, ENTRY.replace("2027-06-30", expires)) == [row]


def test_31_days_ahead_is_not_warned_of(tmp_path):
    assert _checked(tmp_path, ENTRY.replace("2027-06-30", "2027-02-15")) == []


def test_a_rule_named_that_there_is_not_is_an_error_with_the_nearest(tmp_path):
    text = ENTRY.replace("[group-added]", "[group-aded, remote-desktop, rdp, nothing-like]")
    assert _checked(tmp_path, text) == [
        [
            4,
            13,
            "error",
            "no rule is named group-aded, by its id or its file name: did you mean group-added?",
        ],
        [
            4,
            25,
            "error",
            "remote-desktop does not map a column as one of its accounts, so nothing "
            "would be left out",
        ],
        [
            4,
            41,
            "error",
            "rdp does not map a column as one of its accounts, so nothing would be left out",
        ],
        [4, 46, "error", "no rule is named nothing-like, by its id or its file name"],
    ]


def test_a_name_two_rules_share_is_fine_when_either_maps_the_kind(tmp_path):
    # remote-desktop is one rule's id, and here another's file name: the exclusion is applied
    # to both, so it is only a problem when neither maps an account.
    loaded = _load(tmp_path, ENTRY.replace("[group-added]", "[remote-desktop]"))
    assert "does not map" in _rows(exclusions.check(loaded, RULES, TODAY))[0][3]
    other = {"alert": {"entity_mappings": {"accounts": [{"upn_column": "AccountUpn"}]}}}
    both = [*RULES, (Path("rules", "identity", "remote-desktop.yaml"), other)]
    assert exclusions.check(loaded, both, TODAY) == []
    assert exclusions.check(loaded, both[::-1], TODAY) == []


def test_every_rule_needs_one_rule_that_maps_the_kind(tmp_path):
    text = ENTRY.replace("kind: accounts", "kind: urls").replace("[group-added]", '["*"]')
    assert _checked(tmp_path, text) == [
        [4, 12, "error", "no rule maps a column as one of its urls"]
    ]
    assert _checked(tmp_path, ENTRY.replace("[group-added]", '["*"]')) == []


def test_columns_must_be_mapped_by_a_rule_it_applies_to(tmp_path):
    text = ENTRY + "    columns: [TargetAccountUpn, AccountSid]\n"
    assert _checked(tmp_path, text) == [
        [7, 33, "error", "no rule it applies to maps AccountSid as one of its accounts"]
    ]
    text = ENTRY + "    columns: [AccountSid]\n"
    assert _checked(tmp_path, text) == [
        [
            4,
            13,
            "error",
            "group-added does not map AccountSid as one of its accounts, so nothing "
            "would be left out",
        ]
    ]
    text = ENTRY.replace("[group-added]", '["*"]') + "    columns: [DeviceName]\n"
    assert _checked(tmp_path, text) == [
        [4, 12, "error", "no rule maps DeviceName as one of its accounts"]
    ]


def test_a_value_is_lowered_as_kusto_lowers_it():
    # Asked of the Kusto emulator: tolower keeps the dotted capital I, and writes a capital
    # sigma as the same small sigma at a word's end. Python's lower() does neither.
    written = "\u0130STANBUL \u039f\u0394\u039f\u03a3 STRA\u1e9eE"
    assert exclusions.lowered(written) == "\u0130stanbul \u03bf\u03b4\u03bf\u03c3 stra\u00dfe"
    assert written.lower() != exclusions.lowered(written)


def test_without_exclusions_a_query_is_unchanged():
    assert exclusions.apply("A\n", "") == "A\n"
    assert exclusions.where(["a"], {"hosts": ["H"]}, [], TODAY) == ""
