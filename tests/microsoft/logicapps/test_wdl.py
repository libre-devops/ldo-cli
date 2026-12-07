"""microsoft.logicapps.wdl: Logic Apps' own schema of a workflow definition, as Microsoft
publishes it under the MIT licence, corrected and shipped with Microsoft's notice."""

import copy
import json
from pathlib import Path

from fakes.logicapps import CODE_VIEW
from libre_devops_helpers.microsoft.logicapps import wdl

NOTICE = Path(__file__).resolve().parents[3] / "third_party" / "logic-apps" / "LICENSE"


def _messages(definition):
    return [problem.message for problem in wdl.schema().check(definition)]


def _definition(actions):
    definition = copy.deepcopy(CODE_VIEW["definition"])
    definition["actions"] = actions
    return definition


def test_the_file_says_what_it_is_and_carries_microsoft_s_notice_in_full():
    document = wdl.document()
    assert list(document)[:2] == ["$schema", "$comment"]
    assert "$id" not in document  # it is not Microsoft's file, at Microsoft's address
    comment = document["$comment"]
    assert comment.startswith(f"{wdl.NAME} (2016-06-01)")
    assert comment.endswith(NOTICE.read_text("utf-8").strip())
    assert "Copyright (c) 2026 Microsoft Corporation" in comment
    assert json.loads(wdl.text()) == document


def test_it_is_read_once():
    assert wdl.schema() is wdl.schema()


def test_a_real_definition_passes():
    assert _messages(CODE_VIEW["definition"]) == []


def test_values_in_lower_case_and_expressions_for_numbers_are_taken():
    retry = {"type": "none", "count": "@parameters('retries')"}
    call = {"type": "Http", "inputs": {"method": "GET", "uri": "https://x", "retryPolicy": retry}}
    variable = {
        "type": "InitializeVariable",
        "inputs": {"variables": [{"name": "v", "type": "array"}]},
    }
    assert _messages(_definition({"Call": call, "Set": variable})) == []


def test_a_managed_identity_signs_in_and_javascript_runs():
    sign_in = {"type": "ManagedServiceIdentity", "audience": "https://graph.microsoft.com"}
    call = {
        "type": "Http",
        "inputs": {"method": "GET", "uri": "https://x", "authentication": sign_in},
    }
    code = {"type": "JavaScriptCode", "inputs": {"code": "return 1;"}}
    assert _messages(_definition({"Call": call, "Code": code})) == []
    assert _messages(_definition({"Code": {"type": "JavaScriptCode", "inputs": {}}})) == [
        "actions.Code.inputs: has no code, which it needs (The JavaScript to run)"
    ]


def test_actions_inside_loops_conditions_switches_and_scopes_are_checked():
    wrong = {"Inner": {"type": "Htpp"}}
    containers = {
        "Loop": {"type": "Foreach", "foreach": "@x", "actions": wrong},
        "When": {"type": "If", "expression": {}, "actions": {}, "else": {"actions": wrong}},
        "Pick": {
            "type": "Switch",
            "expression": "@x",
            "cases": {"A": {"case": "a", "actions": wrong}},
        },
        "Wait": {"type": "Until", "expression": "@x", "limit": {}, "actions": wrong},
        "Try": {"type": "Scope", "actions": wrong},
    }
    for name, container in containers.items():
        [message] = _messages(_definition({name: container}))
        inner = (
            "else.actions" if name == "When" else "cases.A.actions" if name == "Pick" else "actions"
        )
        assert message.startswith(f"actions.{name}.{inner}.Inner.type: Htpp is not one of")
        assert message.endswith("did you mean Http?")
