"""Which files are policies and tests, which folders hold them, and which belong together."""

import os
import sys
from pathlib import Path

import pytest

from fakes.tfpolicy import policy, policytest, write_policies
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.terraform.policy.files import find

POLICY = policy()
TESTS = policytest()


@pytest.fixture
def here(tmp_path, monkeypatch):
    """An empty current folder, so that paths are as someone types them."""
    monkeypatch.chdir(tmp_path)
    return tmp_path


def held(tree):
    """Each folder of a tree, with the names of its policies and tests."""
    return [
        (
            folder.path.as_posix(),
            [source.path.as_posix() for source in folder.policies],
            [source.path.as_posix() for source in folder.tests],
        )
        for folder in tree.folders
    ]


def test_tests_beside_the_policies_folder_are_found_by_themselves(here):
    write_policies(here)
    tree = find()
    assert (tree.root, tree.tests_root) == (Path("policies"), Path("tests"))
    assert held(tree) == [
        ("policies", ["policies/modules.policy.hcl"], ["tests/modules.policytest.hcl"])
    ]
    assert [source.is_test for source in tree.sources.values()] == [False, True]
    assert tree.strays == ()


def test_tests_are_the_policies_own_folder_when_there_are_none_beside_it(here):
    write_policies(
        here,
        {
            "policies/a.policy.hcl": POLICY,
            "policies/a.policytest.hcl": TESTS,
            "tests/default.tftest.hcl": "",
        },
    )
    tree = find()
    assert tree.tests_root == Path("policies")
    assert held(tree) == [("policies", ["policies/a.policy.hcl"], ["policies/a.policytest.hcl"])]


def test_the_folder_tests_is_beside_the_one_named_wherever_that_is(here, monkeypatch):
    write_policies(here / "module")
    assert find(here / "module" / "policies").tests_root == here / "module" / "tests"
    monkeypatch.chdir(here / "module" / "policies")
    tree = find(Path("."))
    assert tree.tests_root == Path("../tests")
    assert held(tree) == [
        (".", ["modules.policy.hcl"], ["../tests/modules.policytest.hcl"]),
    ]


def test_each_folder_of_policies_goes_with_the_tests_in_the_same_place(here):
    write_policies(
        here,
        {
            "policies/b.policy.hcl": POLICY,
            "policies/a.policy.hcl": POLICY,
            "policies/deep/er/c.policy.hcl": POLICY,
            "policies/.hidden/d.policy.hcl": "{",
            "checks/z.policytest.hcl": TESTS,
            "checks/deep/er/c.policytest.hcl": TESTS,
            "checks/deep/lost.policytest.hcl": TESTS,
            "checks/.hidden/e.policytest.hcl": "{",
        },
    )
    tree = find(Path("policies"), Path("checks"))
    assert held(tree) == [
        (
            "policies",
            ["policies/a.policy.hcl", "policies/b.policy.hcl"],
            ["checks/z.policytest.hcl"],
        ),
        (
            "policies/deep/er",
            ["policies/deep/er/c.policy.hcl"],
            ["checks/deep/er/c.policytest.hcl"],
        ),
    ]
    assert [stray.path.as_posix() for stray in tree.strays] == ["checks/deep/lost.policytest.hcl"]


def test_a_folder_with_no_tests_has_none(here):
    write_policies(here, {"policies/a.policy.hcl": POLICY})
    (folder,) = find().folders
    assert (folder.tests_path, folder.tests) == (Path("policies"), ())


def test_a_test_beside_policies_whose_tests_are_kept_apart_belongs_to_none(here):
    write_policies(here)
    write_policies(here, {"policies/beside.policytest.hcl": TESTS})
    assert [stray.path.name for stray in find().strays] == ["beside.policytest.hcl"]


def test_what_tfpolicy_reads_beside_the_hcl_goes_with_its_folder(here):
    write_policies(here)
    write_policies(
        here,
        {
            "policies/more.policy.json": "{}",
            "policies/README.md": "",
            "policies/near.policies.hcl": "",
            "tests/more.policytest.json": "{}",
            "tests/more.tftest.hcl": "",
        },
    )
    tree = find()
    assert [path.as_posix() for path in tree.folders[0].files] == [
        "policies/modules.policy.hcl",
        "policies/more.policy.json",
        "tests/modules.policytest.hcl",
        "tests/more.policytest.json",
    ]
    assert "policies/near.policies.hcl" in [path.as_posix() for path in tree.files]


def test_a_tests_folder_among_the_policies_is_read_once(here):
    write_policies(here, {"p/a.policy.hcl": POLICY, "p/tests/a.policytest.hcl": TESTS})
    tree = find(Path("p"), Path("p/tests"))
    assert [path.as_posix() for path in tree.files] == [
        "p/a.policy.hcl",
        "p/tests/a.policytest.hcl",
    ]
    assert len(tree.folders[0].tests) == 1
    assert tree.strays == ()


def test_a_file_that_cannot_be_read_says_why_and_the_rest_are_read(here):
    write_policies(here)
    write_policies(here, {"policies/open.policy.hcl": 'x = 1\ny = "\n'})
    (here / "policies" / "latin.policy.hcl").write_bytes(b"# one\n# caf\xe9\n")
    sources = {path.name: source for path, source in find().sources.items()}
    assert str(sources["open.policy.hcl"].error) == "line 2: a string is not closed"
    assert str(sources["latin.policy.hcl"].error) == "line 2: this is not UTF-8 text"
    assert sources["latin.policy.hcl"].policies == []
    assert sources["modules.policy.hcl"].error is None
    assert [block.name for block in sources["modules.policy.hcl"].policies] == ["pinned"]


def test_no_folder_and_no_policies_are_errors(here):
    write_policies(here, {"empty/.git/a.policy.hcl": POLICY, "file.policy.hcl": POLICY})
    for path, tests, message in (
        ("nowhere", None, "no such folder: nowhere"),
        ("file.policy.hcl", None, "not a folder: file.policy.hcl"),
        ("empty", "nowhere", "no such folder: nowhere"),
        ("empty", None, r"No policies \(files ending \.policy\.hcl\) in empty"),
    ):
        with pytest.raises(InputError, match=message) as raised:
            find(Path(path), Path(tests) if tests else None)
        assert raised.value.hint


@pytest.mark.skipif(
    sys.platform == "win32" or os.geteuid() == 0, reason="needs a folder that cannot be read"
)
def test_a_folder_or_file_that_cannot_be_opened_is_an_error_not_passed_over(here):
    write_policies(here)
    write_policies(here, {"policies/shut/a.policy.hcl": POLICY})
    shut = here / "policies" / "shut"
    shut.chmod(0)
    try:
        with pytest.raises(InputError, match="cannot read policies/shut: Permission denied"):
            find()
    finally:
        shut.chmod(0o700)
    (shut / "a.policy.hcl").chmod(0)
    with pytest.raises(InputError, match=r"cannot read policies/shut/a\.policy\.hcl"):
        find()


@pytest.fixture
def linked(here):
    """Policies and tests with links in their folders: to a folder elsewhere that has some of
    each, to one beside them, back to one they are in, to a file and to nothing."""
    if sys.platform == "win32":
        pytest.skip("making links needs privileges on Windows")
    write_policies(here / "shared")
    write_policies(
        here, {"policies/ours/a.policy.hcl": POLICY, "tests/ours/a.policytest.hcl": TESTS}
    )
    (here / "policies" / ".terraform").mkdir()
    for link, target in {
        "policies/.terraform/cache": "../../shared",
        "policies/.shared": "../shared",
        "policies/common": "../shared/policies",
        "policies/nothing": "nothing",
        "policies/ours/b.policy.hcl": "a.policy.hcl",
        "policies/ours/up": "..",
        "tests/common": "../shared/tests",
        "tests/again": "ours",
    }.items():
        (here / link).symlink_to(target)
    return here


def test_a_linked_folder_is_not_followed_but_a_linked_file_is_read(linked):
    tree = find()
    policies = ["policies/ours/a.policy.hcl", "policies/ours/b.policy.hcl"]
    assert held(tree) == [("policies/ours", policies, ["tests/ours/a.policytest.hcl"])]
    assert [link.as_posix() for link in tree.links] == [
        "policies/common",
        "policies/ours/up",
        "tests/again",
        "tests/common",
    ]
    assert tree.strays == ()


def test_a_linked_folder_is_read_when_it_is_the_one_named(linked):
    tree = find(Path("policies/common"), Path("tests/common"))
    assert held(tree) == [
        (
            "policies/common",
            ["policies/common/modules.policy.hcl"],
            ["tests/common/modules.policytest.hcl"],
        )
    ]
    assert (tree.links, tree.strays) == ((), ())


def test_policies_only_a_link_leads_to_are_not_found_and_the_hint_says_why(linked):
    (linked / "empty").mkdir()
    (linked / "empty" / "common").symlink_to("../shared/policies")
    with pytest.raises(InputError, match="No policies") as raised:
        find(Path("empty"))
    assert "linked folders are passed over" in str(raised.value.hint)


def test_tests_only_a_link_leads_to_never_run(linked):
    write_policies(linked, {"policies/net/a.policy.hcl": POLICY, "tests/x/a.policytest.hcl": TESTS})
    (linked / "tests" / "net").symlink_to("x")
    tree = find()
    assert held(tree)[0] == ("policies/net", ["policies/net/a.policy.hcl"], [])
    assert [stray.path.as_posix() for stray in tree.strays] == ["tests/x/a.policytest.hcl"]


def test_a_link_among_tests_inside_the_policies_is_named_once(linked):
    (linked / "policies" / "ours" / "checks").mkdir()
    (linked / "policies" / "ours" / "checks" / "shared").symlink_to(linked / "shared")
    tree = find(Path("policies/ours"), linked / "policies" / "ours" / "checks")
    assert [link.as_posix() for link in tree.links] == [
        "policies/ours/up",
        "policies/ours/checks/shared",
    ]


def test_tests_a_link_leads_to_among_the_policies_are_read_once(here, linked):
    write_policies(here / "m", {"policies/a.policy.hcl": POLICY})
    write_policies(here / "m", {"policies/checks/a.policytest.hcl": TESTS})
    (here / "m" / "tests").symlink_to("policies/checks", target_is_directory=True)
    tree = find(Path("m/policies"))
    assert held(tree) == [("m/policies", ["m/policies/a.policy.hcl"], ["m/tests/a.policytest.hcl"])]
    assert [path.as_posix() for path in tree.files] == [
        "m/policies/a.policy.hcl",
        "m/policies/checks/a.policytest.hcl",
    ]
    assert tree.strays == ()
    assert tree.policies_for(tree.files[1]) == Path("m/policies")


def test_targets_start_from_the_folder_of_the_policies(here):
    write_policies(here, {"p/deep/a.policy.hcl": POLICY, "t/deep/a.policytest.hcl": TESTS})
    tree = find(Path("p"), Path("t"))
    assert tree.policies_for(Path("t/deep/a.policytest.hcl")) == Path("p/deep")
    assert tree.policies_for(Path("t/a.policytest.hcl")) == Path("p")
    assert tree.policies_for(Path("p/deep/a.policytest.hcl")) == Path("p/deep")
