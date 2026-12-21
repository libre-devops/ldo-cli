import copy
import json
from datetime import UTC, datetime

import pytest

from fakes.logicapps import CODE_VIEW, CREATED_RESULT, HANDLER, READ_RESULT
from libre_devops_helpers.microsoft.logicapps import (
    EvaluationError,
    parameter_values,
    parse,
    simulate,
)


def doc(document):
    return parse(json.dumps(document), default_name="handler")


def bare(actions: dict, **definition) -> dict:
    return {"triggers": {"manual": {"type": "Request"}}, "actions": actions, **definition}


def run(actions: dict, **options):
    return simulate(doc(bare(actions)), **options)


def steps(simulation) -> list[tuple[str, str]]:
    return [(step.action, step.status) for step in simulation.steps]


def outputs(simulation, action: str):
    return next(step.outputs for step in simulation.steps if step.action == action)


# A create handler, end to end ----------------------------------------------------------


def test_a_handler_runs_with_its_calls_mocked_and_shows_what_it_sends():
    result = simulate(
        doc(HANDLER),
        trigger={"id": 42},
        mocks={"Read": [READ_RESULT], "Create": [CREATED_RESULT]},
    )
    assert (result.workflow, result.status) == ("handler", "Succeeded")
    assert steps(result) == [
        ("Read", "Succeeded"),
        ("Compose_the_ticket", "Succeeded"),
        ("Read_failed", "Skipped"),
        ("Create", "Succeeded"),
    ]
    read, _, _, create = result.steps
    assert read.inputs["uri"] == "https://api.example.com/incidents/42"
    assert create.inputs["body"] == {
        "short_description": "SIR: PHISH REPORTED",
        "hosts": "web01, web02",
    }
    assert create.outputs == {"statusCode": 201, "body": {}}


def test_a_failed_read_runs_the_failure_path_and_terminate_ends_the_run():
    result = simulate(
        doc(HANDLER),
        trigger={"id": 42},
        mocks={"Read": [{"status": "failed"}], "Create": [CREATED_RESULT]},
    )
    assert result.status == "Failed"
    assert steps(result) == [
        ("Read", "Failed"),
        ("Compose_the_ticket", "Skipped"),
        ("Read_failed", "Succeeded"),
    ]


def test_an_expression_error_names_the_action_it_is_in():
    empty_read = {"status": "Succeeded", "outputs": {"statusCode": 200, "body": {"title": "x"}}}
    with pytest.raises(EvaluationError, match=r"^Compose_the_ticket: join\(\) of None"):
        simulate(doc(HANDLER), trigger={"id": 1}, mocks={"Read": [empty_read]})


def test_a_call_out_with_no_mock_cannot_run():
    with pytest.raises(EvaluationError, match=r"^Read: a Http action cannot run offline") as raised:
        simulate(doc(HANDLER), trigger={"id": 1})
    assert raised.value.hint == "give Read a mock result"


def test_a_mock_for_an_action_that_is_not_there_is_refused():
    with pytest.raises(EvaluationError, match=r"does not have: \['Raed'\]"):
        simulate(doc(HANDLER), mocks={"Raed": [READ_RESULT]})


def test_a_mocks_status_must_be_one_the_engine_has():
    with pytest.raises(EvaluationError, match="not 'Done'"):
        simulate(doc(HANDLER), trigger={"id": 1}, mocks={"Read": [{"status": "Done"}]})


# Parameters --------------------------------------------------------------------------


def test_parameters_come_from_the_wrapper_then_the_defaults_then_what_is_given():
    assert parameter_values(doc(CODE_VIEW))["ticket_prefix"] == "SIR"
    assert parameter_values(doc(HANDLER)) == {"ticket_prefix": "SIR"}
    result = simulate(doc(CODE_VIEW), parameters={"ticket_prefix": "INC"})
    assert outputs(result, "Compose") == "INC"


# Ordering and skipping ---------------------------------------------------------------


def test_actions_run_after_what_they_name_whatever_order_they_are_declared_in():
    result = run(
        {
            "Second": {
                "type": "Compose",
                "inputs": "@outputs('First')",
                "runAfter": {"First": ["Succeeded"]},
            },
            "First": {"type": "Compose", "inputs": 1},
        }
    )
    assert steps(result)[0] == ("First", "Succeeded")
    assert outputs(result, "Second") == 1


def test_a_run_after_cycle_cannot_run():
    actions = {
        "A": {"type": "Compose", "inputs": 1, "runAfter": {"B": ["Succeeded"]}},
        "B": {"type": "Compose", "inputs": 1, "runAfter": {"A": ["Succeeded"]}},
    }
    with pytest.raises(EvaluationError, match="in a cycle: \\['A', 'B'\\]"):
        run(actions)


def test_an_unhandled_failure_fails_the_run_and_a_handled_one_does_not():
    failing = {"Call": {"type": "Http"}}
    mocks = {"Call": [{"status": "TimedOut"}]}
    assert run(failing, mocks=mocks).status == "Failed"
    handled = {
        **failing,
        "Handle": {"type": "Compose", "inputs": "x", "runAfter": {"Call": ["TimedOut"]}},
    }
    assert run(handled, mocks=mocks).status == "Succeeded"


def test_a_mocked_api_connection_leaves_its_host_alone():
    actions = {
        "Find": {
            "type": "ApiConnection",
            "inputs": {
                "host": {"connection": {"name": "@parameters('$connections')['x']"}},
                "path": "/table/@{encodeURIComponent('incident')}",
            },
        }
    }
    result = run(actions, mocks={"Find": [{"outputs": {"body": []}}]})
    assert result.steps[0].inputs == {"path": "/table/incident"}


def test_each_run_of_a_mocked_action_takes_the_next_result_and_the_last_repeats():
    actions = {
        "Each": {
            "type": "Foreach",
            "foreach": "@createArray(1, 2, 3)",
            "actions": {"Call": {"type": "Http", "inputs": "@item()"}},
        }
    }
    mocks = {"Call": [{"outputs": "first"}, {"outputs": "rest"}]}
    calls = [step for step in run(actions, mocks=mocks).steps if step.action == "Each/Call"]
    assert [(step.inputs, step.outputs) for step in calls] == [
        (1, "first"),
        (2, "rest"),
        (3, "rest"),
    ]


# Data actions ------------------------------------------------------------------------


def test_filter_select_and_parse_json_work_item_by_item():
    actions = {
        "Parse": {"type": "ParseJson", "inputs": {"content": '[{"n": 1}, {"n": 2}, {"n": 3}]'}},
        "Keep": {
            "type": "Query",
            "inputs": {"from": "@body('Parse')", "where": "@greater(item()?['n'], 1)"},
            "runAfter": {"Parse": ["Succeeded"]},
        },
        "Pick": {
            "type": "Select",
            "inputs": {"from": "@body('Keep')", "select": {"value": "@item()?['n']"}},
            "runAfter": {"Keep": ["Succeeded"]},
        },
        "Pause": {"type": "Wait", "inputs": {"interval": {"count": 1, "unit": "Second"}}},
    }
    result = run(actions)
    assert outputs(result, "Keep") == {"body": [{"n": 2}, {"n": 3}]}
    assert outputs(result, "Pick") == {"body": [{"value": 2}, {"value": 3}]}
    assert ("Pause", "Succeeded") in steps(result)


@pytest.mark.parametrize(
    ("action", "message"),
    [
        (
            {"type": "ParseJson", "inputs": {"content": "{not json"}},
            "Parse JSON content is not JSON",
        ),
        ({"type": "Query", "inputs": {"from": "x", "where": "@true"}}, "from is not an array"),
        ({"type": "Foreach", "foreach": "@null", "actions": {}}, "foreach is not an array"),
        ({"type": "Until", "expression": "@true", "limit": {"count": 0}}, "limit.count"),
        ({"type": "Mystery"}, "a Mystery action cannot run offline"),
        ({}, "a typeless action cannot run offline"),
    ],
    ids=["parse-json", "query", "foreach", "until", "unknown-type", "no-type"],
)
def test_data_and_containers_refuse_what_the_engine_refuses(action, message):
    with pytest.raises(EvaluationError, match=f"^Broken: {message}"):
        run({"Broken": action})


# Containers --------------------------------------------------------------------------


def test_if_runs_one_branch_and_switch_one_case():
    actions = {
        "Decide": {
            "type": "If",
            "expression": {"equals": ["@triggerBody()?['kind']", "mde"]},
            "actions": {"Yes": {"type": "Compose", "inputs": 1}},
            "else": {"actions": {"No": {"type": "Compose", "inputs": 2}}},
        },
        "Route": {
            "type": "Switch",
            "expression": "@triggerBody()?['kind']",
            "cases": {
                "Other": {
                    "case": "other",
                    "actions": {"Other_case": {"type": "Compose", "inputs": 3}},
                },
                "Mde": {"case": "mde", "actions": {"Mde_case": {"type": "Compose", "inputs": 4}}},
            },
            "default": {"actions": {"Fallback": {"type": "Compose", "inputs": 5}}},
        },
    }
    ran = [action for action, _ in steps(run(actions, trigger={"kind": "mde"}))]
    assert ran == ["Decide/Yes", "Decide", "Route/Mde_case", "Route"]
    ran = [action for action, _ in steps(run(actions, trigger={"kind": "x"}))]
    assert ran == ["Decide/No", "Decide", "Route/Fallback", "Route"]


def test_a_container_fails_with_an_unhandled_failure_inside_it():
    actions = {
        "Try": {"type": "Scope", "actions": {"Call": {"type": "Http"}}},
        "Catch": {"type": "Compose", "inputs": "caught", "runAfter": {"Try": ["Failed"]}},
    }
    result = run(actions, mocks={"Call": [{"status": "Failed"}]})
    assert steps(result) == [("Try/Call", "Failed"), ("Try", "Failed"), ("Catch", "Succeeded")]
    assert result.status == "Succeeded"  # the Catch handled the scope's failure


def test_a_foreach_fails_when_any_pass_fails():
    actions = {
        "Each": {
            "type": "Foreach",
            "foreach": "@createArray(1, 2)",
            "actions": {"Call": {"type": "Http"}},
        }
    }
    mocks = {"Call": [{"status": "Succeeded"}, {"status": "Failed"}]}
    assert steps(run(actions, mocks=mocks))[-1] == ("Each", "Failed")


def test_until_repeats_until_its_condition_and_counts_from_zero():
    actions = {
        "Poll": {
            "type": "Until",
            "expression": "@equals(body('Read')?['state'], 'done')",
            "limit": {"count": 5, "timeout": "PT1H"},
            "actions": {
                "Read": {"type": "Http"},
                "Pass": {
                    "type": "Compose",
                    "inputs": "@iterationIndexes('Poll')",
                    "runAfter": {"Read": ["Succeeded"]},
                },
            },
        },
        # An action inside an Until is read after it, and gives its last pass.
        "After": {
            "type": "Compose",
            "inputs": "@body('Read')",
            "runAfter": {"Poll": ["Succeeded"]},
        },
    }
    states = [{"outputs": {"body": {"state": state}}} for state in ("busy", "busy", "done")]
    result = run(actions, mocks={"Read": states})
    passes = [step.outputs for step in result.steps if step.action == "Poll/Pass"]
    assert passes == [0, 1, 2]
    assert outputs(result, "After") == {"state": "done"}


def test_an_until_that_never_meets_its_condition_stops_at_its_count():
    actions = {
        "Poll": {
            "type": "Until",
            "expression": "@false",
            "limit": {"count": 2, "timeout": "PT1H"},
            "actions": {"Tick": {"type": "Compose", "inputs": 1}},
        }
    }
    assert [action for action, _ in steps(run(actions))] == ["Poll/Tick", "Poll/Tick", "Poll"]


# Actions that never run ----------------------------------------------------------------


def statuses(names: list[str], after: list[str]) -> dict:
    """A Compose run after each action in ``after``, however it ended, giving how each
    action in ``names`` ended."""
    return {
        "type": "Compose",
        "inputs": {name: f"@actions('{name}')?['status']" for name in names},
        "runAfter": {before: ["Succeeded", "Failed", "Skipped", "TimedOut"] for before in after},
    }


def test_the_branch_an_if_does_not_take_is_skipped_and_can_be_read():
    actions = {
        "Decide": {
            "type": "If",
            "expression": "@equals(triggerBody()?['kind'], 'mde')",
            "actions": {"Yes": {"type": "Compose", "inputs": 1}},
            "else": {"actions": {"No": {"type": "Compose", "inputs": 2}}},
        },
        "Read": statuses(["Yes", "No"], ["Decide"]),
        "Whole": {
            "type": "Compose",
            "inputs": "@actions('No')",
            "runAfter": {"Read": ["Succeeded"]},
        },
    }
    result = run(actions, trigger={"kind": "mde"})
    assert outputs(result, "Read") == {"Yes": "Succeeded", "No": "Skipped"}
    assert outputs(result, "Whole") == {"name": "No", "status": "Skipped"}
    assert ("Decide/No", "Skipped") not in steps(result)  # it never ran, so it is no step
    other = run(actions, trigger={"kind": "x"})
    assert outputs(other, "Read") == {"Yes": "Skipped", "No": "Succeeded"}


def test_the_body_of_an_action_in_a_branch_not_taken_is_refused_as_for_any_skipped_action():
    actions = {
        "Decide": {
            "type": "If",
            "expression": "@false",
            "actions": {"Yes": {"type": "Compose", "inputs": 1}},
        },
        "Read": {
            "type": "Compose",
            "inputs": "@body('Yes')",
            "runAfter": {"Decide": ["Succeeded"]},
        },
    }
    refused = r"^Read: outputs\('Yes'\) of an action that gave none \(Skipped\)"
    with pytest.raises(EvaluationError, match=refused):
        run(actions)


def test_the_cases_a_switch_does_not_choose_are_skipped_and_so_is_its_default():
    actions = {
        "Route": {
            "type": "Switch",
            "expression": "@triggerBody()?['kind']",
            "cases": {
                "Mde": {"case": "mde", "actions": {"Mde_case": {"type": "Compose", "inputs": 1}}},
                "Mdo": {"case": "mdo", "actions": {"Mdo_case": {"type": "Compose", "inputs": 2}}},
            },
            "default": {"actions": {"Fallback": {"type": "Compose", "inputs": 3}}},
        },
        "Read": statuses(["Mde_case", "Mdo_case", "Fallback"], ["Route"]),
    }
    chose = outputs(run(actions, trigger={"kind": "mdo"}), "Read")
    assert chose == {"Mde_case": "Skipped", "Mdo_case": "Succeeded", "Fallback": "Skipped"}
    fell_back = outputs(run(actions, trigger={"kind": "x"}), "Read")
    assert fell_back == {"Mde_case": "Skipped", "Mdo_case": "Skipped", "Fallback": "Succeeded"}


def test_everything_inside_an_action_skipped_by_its_run_after_is_skipped():
    actions = {
        "Call": {"type": "Http"},
        "Try": {
            "type": "Scope",
            "runAfter": {"Call": ["Failed"]},
            "actions": {"In_scope": {"type": "Compose", "inputs": 1}},
        },
        "Each": {
            "type": "Foreach",
            "foreach": "@createArray(1)",
            "runAfter": {"Call": ["Failed"]},
            "actions": {"In_loop": {"type": "Compose", "inputs": "@item()"}},
        },
        "Read": statuses(["Try", "In_scope", "Each", "In_loop"], ["Try", "Each"]),
    }
    result = run(actions, mocks={"Call": [{}]})
    assert outputs(result, "Read") == {
        "Try": "Skipped",
        "In_scope": "Skipped",
        "Each": "Skipped",
        "In_loop": "Skipped",
    }


def test_actions_nested_in_a_branch_not_taken_are_skipped_at_every_depth():
    inner_switch = {
        "type": "Switch",
        "expression": "x",
        "cases": {
            "One": {"case": "x", "actions": {"Case_action": {"type": "Compose", "inputs": 1}}},
        },
        "default": {"actions": {"Default_action": {"type": "Compose", "inputs": 2}}},
    }
    inner_if = {
        "type": "If",
        "expression": "@true",
        "actions": {"Then_action": {"type": "Compose", "inputs": 3}},
        "else": {"actions": {"Else_action": {"type": "Compose", "inputs": 4}}},
    }
    loop = {
        "type": "Until",
        "expression": "@true",
        "limit": {"count": 1},
        "actions": {"Inner_if": inner_if, "Inner_switch": inner_switch},
    }
    nested = ["Outer", "Loop", "Inner_if", "Then_action", "Else_action"]
    nested += ["Inner_switch", "Case_action", "Default_action"]
    actions = {
        "Decide": {
            "type": "If",
            "expression": "@false",
            "actions": {"Outer": {"type": "Scope", "actions": {"Loop": loop}}},
        },
        "Read": statuses(nested, ["Decide"]),
    }
    assert outputs(run(actions), "Read") == dict.fromkeys(nested, "Skipped")


def test_skipping_never_replaces_a_result_an_action_already_has():
    actions = {
        "Each": {
            "type": "Foreach",
            "foreach": "@createArray(true, false)",
            "actions": {
                "Decide": {
                    "type": "If",
                    "expression": "@item()",
                    "actions": {"Yes": {"type": "Compose", "inputs": 1}},
                    "else": {"actions": {"No": {"type": "Compose", "inputs": 2}}},
                }
            },
        },
        "Read": statuses(["Yes", "No"], ["Each"]),
    }
    # The second pass takes the other branch; Yes keeps what it gave in the first.
    assert outputs(run(actions), "Read") == {"Yes": "Succeeded", "No": "Succeeded"}


# Variables ---------------------------------------------------------------------------


def test_variables_are_initialised_written_and_read():
    actions = {
        "Init": {
            "type": "InitializeVariable",
            "inputs": {
                "variables": [
                    {"name": "rows", "type": "array"},
                    {"name": "text", "type": "String", "value": "a"},
                    {"name": "count", "type": "integer"},
                ]
            },
        },
        "Each": {
            "type": "Foreach",
            "foreach": "@createArray('x', 'y')",
            "runAfter": {"Init": ["Succeeded"]},
            "actions": {
                "Append": {
                    "type": "AppendToArrayVariable",
                    "inputs": {"name": "rows", "value": "@item()"},
                },
                "More": {
                    "type": "AppendToStringVariable",
                    "inputs": {"name": "text", "value": "@item()"},
                },
                "Up": {"type": "IncrementVariable", "inputs": {"name": "count", "value": 2}},
                "Down": {"type": "DecrementVariable", "inputs": {"name": "count"}},
            },
        },
        "Reset": {
            "type": "SetVariable",
            "inputs": {"name": "text", "value": "@{variables('text')}!"},
            "runAfter": {"Each": ["Succeeded"]},
        },
        "Show": {
            "type": "Compose",
            "inputs": {
                "rows": "@variables('rows')",
                "text": "@variables('text')",
                "count": "@variables('count')",
            },
            "runAfter": {"Reset": ["Succeeded"]},
        },
    }
    assert outputs(run(actions), "Show") == {"rows": ["x", "y"], "text": "axy!", "count": 2}


@pytest.mark.parametrize(
    ("action", "message"),
    [
        (
            {"type": "SetVariable", "inputs": {"name": "nope", "value": 1}},
            "before it is initialised",
        ),
        ({"type": "IncrementVariable", "inputs": {"name": "nope"}}, "before it is initialised"),
        ({"type": "AppendToArrayVariable", "inputs": {"name": "text", "value": 1}}, "not an array"),
        ({"type": "AppendToStringVariable", "inputs": {"name": "text", "value": 1}}, "appending 1"),
        ({"type": "IncrementVariable", "inputs": {"name": "text"}}, "stepped by 1"),
    ],
    ids=["set", "increment", "append-array", "append-string", "step-a-string"],
)
def test_variable_writes_the_engine_refuses_are_refused(action, message):
    actions = {
        "Init": {
            "type": "InitializeVariable",
            "inputs": {"variables": [{"name": "text", "type": "string"}]},
        },
        "Write": {**action, "runAfter": {"Init": ["Succeeded"]}},
    }
    with pytest.raises(EvaluationError, match=f"^Write: .*{message}"):
        run(actions)


def test_a_terminate_ends_the_run_with_its_status():
    actions = {
        "Stop": {"type": "Terminate", "inputs": {"runStatus": "Cancelled"}},
        "Never": {"type": "Compose", "inputs": 1, "runAfter": {"Stop": ["Succeeded"]}},
    }
    result = run(actions)
    assert (result.status, steps(result)) == ("Cancelled", [("Stop", "Succeeded")])


def test_a_mocked_terminate_does_not_end_the_run():
    actions = {
        "Stop": {"type": "Terminate", "inputs": {"runStatus": "Failed"}},
        "Then": {"type": "Compose", "inputs": 1, "runAfter": {"Stop": ["Succeeded"]}},
    }
    assert run(actions, mocks={"Stop": [{}]}).status == "Succeeded"


def test_the_definition_is_not_changed_by_a_run():
    document = copy.deepcopy(HANDLER)
    simulate(doc(document), trigger={"id": 1}, mocks={"Read": [READ_RESULT], "Create": [{}]})
    assert document == HANDLER


def test_a_catch_reads_what_failed_in_its_scope_with_result():
    actions = {
        "Try": {
            "type": "Scope",
            "actions": {"Call": {"type": "Http"}, "Next": {"type": "Compose", "inputs": 1}},
        },
        "Catch": {
            "type": "Query",
            "inputs": {"from": "@result('Try')", "where": "@equals(item()?['status'], 'Failed')"},
            "runAfter": {"Try": ["Failed"]},
        },
        "Stamp": {"type": "Compose", "inputs": "@{workflow()?['name']} @{utcNow('yyyy')}"},
    }
    result = run(
        actions, mocks={"Call": [{"status": "Failed"}]}, now=datetime(2026, 1, 1, tzinfo=UTC)
    )
    caught = outputs(result, "Catch")["body"]
    assert [(item["name"], item["status"]) for item in caught] == [("Call", "Failed")]
    assert outputs(result, "Stamp") == "handler 2026"
