"""core.json_patch: every case in fakes/shared/json-patch.json, which LibreDevOpsHelpers'
Invoke-LdoJsonPatch meets too, and that the document given is never changed."""

import contextlib
import copy

import pytest

from fakes.shared_cases import cases, ids
from libre_devops_helpers.core import json_patch
from libre_devops_helpers.core.errors import InputError

CASES = cases("json-patch")
APPLIED = [case for case in CASES if "result" in case]
REFUSED = [case for case in CASES if "refused" in case]


@pytest.mark.parametrize("case", APPLIED, ids=ids(APPLIED))
def test_each_shared_case(case):
    assert json_patch.apply(case["document"], case["patch"]) == case["result"]


@pytest.mark.parametrize("case", REFUSED, ids=ids(REFUSED))
def test_each_shared_refusal(case):
    with pytest.raises(InputError) as raised:
        json_patch.apply(case["document"], case["patch"])
    assert (str(raised.value), raised.value.hint or "") == (case["refused"], case["hint"])


@pytest.mark.parametrize("case", CASES, ids=ids(CASES))
def test_the_document_given_is_left_as_it_was(case):
    before = copy.deepcopy(case["document"])
    with contextlib.suppress(InputError):
        json_patch.apply(case["document"], case["patch"])
    assert case["document"] == before


def test_a_test_tells_true_from_one_and_a_list_from_a_longer_one():
    document = {"flag": True, "items": [1, 2]}
    for path, value in (("/flag", 1), ("/items", [1, 2, 3]), ("/items", {"0": 1})):
        with pytest.raises(InputError, match="does not hold the value tested"):
            json_patch.apply(document, [{"op": "test", "path": path, "value": value}])
