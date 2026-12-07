"""microsoft.logicapps.action_checks: what is wrong with a workflow's actions, however
nested, and where each problem is."""

import copy

import pytest

from fakes.logicapps import ORDERED
from libre_devops_helpers.microsoft.logicapps import parse
from libre_devops_helpers.microsoft.logicapps.action_checks import ActionProblem, problems


def findings(actions: dict) -> list[tuple[str, str, str]]:
    return [(problem.severity, problem.rule, problem.message) for problem in problems(actions)]


def rules(actions: dict) -> list[str]:
    return [rule for _, rule, _ in findings(actions)]


def ordered_actions() -> dict:
    return copy.deepcopy(ORDERED["definition"]["actions"])


# runAfter levels ---------------------------------------------------------------------


def ordered_with(where: tuple[str, ...], run_after: str) -> dict:
    """ORDERED's actions, with the one at ``where`` (keys down) run after another."""
    actions = ordered_actions()
    node = actions
    for key in where:
        node = node[key]
    node["runAfter"] = {run_after: ["Succeeded"]}
    return actions


def test_a_loop_whose_body_orders_its_own_siblings_passes():
    assert findings(ordered_actions()) == []


@pytest.mark.parametrize(
    ("where", "run_after", "message"),
    [
        (("Done",), "Keep", "Done runs after Each/Keep, which is not at the same level"),
        (("Each", "actions", "Keep"), "Read", "Each/Keep runs after Read, which"),
        (("Each",), "Get", "Each runs after Each/Get, which"),
        (("Each", "actions", "Get"), "Each", "Each/Get runs after Each, which"),
        (
            ("Each", "actions", "Decide", "else", "actions", "No"),
            "Yes",
            "Each/Decide/No runs after Each/Decide/Yes, which",
        ),
        (
            ("Each", "actions", "Route", "cases", "b", "actions", "CaseB"),
            "CaseA",
            "Each/Route/CaseB runs after Each/Route/CaseA, which",
        ),
        (("Read",), "Read", "Read runs after itself"),
    ],
    ids=[
        "into-a-container",
        "out-of-its-own",
        "its-child",
        "its-parent",
        "else-to-then",
        "case-to-case",
        "itself",
    ],
)
def test_a_run_after_at_another_level_is_an_error_at_its_entry(where, run_after, message):
    (problem,) = problems(ordered_with(where, run_after))
    assert (problem.severity, problem.rule) == ("error", "runafter-not-sibling")
    assert problem.message.startswith(message)
    assert (problem.path, problem.key) == ((*where, "runAfter", run_after), True)


def test_a_run_after_naming_nothing_declared_is_left_to_a_reference_check():
    assert findings(ordered_with(("Done",), "Nowhere")) == []


# Action shapes -----------------------------------------------------------------------


def test_well_formed_control_and_data_actions_pass():
    actions = {
        "Keep": {"type": "Query", "inputs": {"from": "@body('x')", "where": "@true"}},
        "Pick": {"type": "Select", "inputs": {"from": "@body('x')", "select": "@item()"}},
        "Wait": {
            "type": "Until",
            "expression": "@true",
            "limit": {"count": 5, "timeout": "PT1H"},
            "actions": {},
        },
    }
    assert findings(actions) == []


def test_a_select_pasted_in_as_a_query_fails_on_both_counts_at_its_name():
    actions = {"Pick": {"type": "Query", "inputs": {"from": "@body('x')", "select": "@item()"}}}
    (problem,) = problems(actions)
    assert (problem.severity, problem.rule) == ("error", "action-shape")
    assert problem.message.startswith("Pick (Query) has no inputs.where, which its type needs")
    assert "is this meant to be a Select?" in problem.message
    assert (problem.path, problem.key) == (("Pick",), True)


@pytest.mark.parametrize(
    ("action", "missing"),
    [
        ({"type": "Until", "expression": "@true", "limit": {"count": 5}}, "limit.timeout"),
        ({"type": "Foreach", "actions": {}}, "foreach"),
        ({"type": "If", "actions": {}}, "expression"),
        ({"type": "switch", "cases": {}}, "expression"),  # the type's case does not matter
        ({"type": "Select", "inputs": {"select": "@item()"}}, "inputs.from"),
    ],
    ids=["until-limit", "foreach", "if", "switch", "select"],
)
def test_an_action_missing_what_its_type_needs_is_an_error(action, missing):
    ((_, rule, message),) = findings({"Broken": action})
    assert rule == "action-shape"
    assert f"has no {missing}," in message


def test_templated_inputs_are_not_judged():
    text = '{"triggers": {}, "actions": {"Keep": {"type": "Query", "inputs": ${jsonencode(x)}}}}'
    assert problems(parse(text).actions) == []


# Variable writes under a parallel Foreach ----------------------------------------------


def loop(actions: dict, **settings) -> dict:
    return {"type": "Foreach", "foreach": "@body('x')", "actions": actions, **settings}


SEQUENTIAL = {"runtimeConfiguration": {"concurrency": {"repetitions": 1}}}
APPEND = {"type": "AppendToArrayVariable", "inputs": {"name": "rows", "value": "@body('x')"}}


def test_an_append_in_a_sequential_loop_inside_a_parallel_one_names_the_outer_loop():
    actions = {
        "Outer": loop(
            {"Inner": loop({"Append": APPEND}, **SEQUENTIAL)},
            runtimeConfiguration={"concurrency": {"repetitions": 4}},
        )
    }
    (problem,) = problems(actions)
    assert (problem.severity, problem.rule) == ("warning", "variable-write-in-parallel-loop")
    assert problem.message.startswith(
        "Outer/Inner/Append writes variable 'rows' inside Outer, a Foreach that runs in parallel"
    )
    assert problem.path == ("Outer", "actions", "Inner", "actions", "Append")


def test_a_loop_with_no_concurrency_setting_runs_in_parallel():
    actions = {"Each": loop({"Count": {"type": "IncrementVariable", "inputs": {"name": "n"}}})}
    assert rules(actions) == ["variable-write-in-parallel-loop"]


def test_both_parallel_loops_are_named():
    actions = {"Outer": loop({"Inner": loop({"Append": APPEND})})}
    ((_, _, message),) = findings(actions)
    assert "inside Outer, Outer/Inner, Foreach loops that run in parallel" in message


@pytest.mark.parametrize(
    "settings",
    [SEQUENTIAL, {"operationOptions": "Sequential"}],
    ids=["one-at-a-time", "sequential"],
)
def test_a_sequential_loop_all_the_way_down_passes(settings):
    actions = {"Outer": loop({"Inner": loop({"Append": APPEND}, **settings)}, **settings)}
    assert findings(actions) == []


def test_a_write_outside_any_loop_passes():
    assert findings({"Append": APPEND}) == []


def test_a_templated_concurrency_is_not_judged():
    settings = {"runtimeConfiguration": {"concurrency": {"repetitions": "TFTPL_TOKEN"}}}
    assert findings({"Each": loop({"Append": APPEND}, **settings)}) == []


# item() outside an iteration ---------------------------------------------------------


def test_item_is_bound_in_a_loop_and_in_a_filter_or_select():
    actions = {
        "Keep": {"type": "Query", "inputs": {"from": "@body('x')", "where": "@equals(item(), 1)"}},
        "Pick": {"type": "Select", "inputs": {"from": "@body('x')", "select": {"a": "@item()"}}},
        "Each": loop(
            {
                "Use": {"type": "Compose", "inputs": "@{item()?['name']}"},
                "Named": {"type": "Compose", "inputs": "@items('Each')"},
            }
        ),
    }
    assert findings(actions) == []


def test_item_in_a_compose_outside_any_loop_is_an_error_at_its_value():
    actions = {"Route": {"type": "Compose", "inputs": {"handler": "@toLower(item()?['handler'])"}}}
    (problem,) = problems(actions)
    assert (problem.severity, problem.rule) == ("error", "item-outside-iteration")
    assert problem.message.startswith("Route uses item() outside a Foreach")
    assert (problem.path, problem.key) == (("Route", "inputs", "handler"), False)


def test_item_in_a_filters_from_is_not_bound_by_the_filter():
    actions = {"Keep": {"type": "Query", "inputs": {"from": "@item()", "where": "@true"}}}
    assert rules(actions) == ["item-outside-iteration"]


def test_a_loops_own_foreach_is_evaluated_outside_it():
    assert rules({"Each": loop({}, foreach="@item()")}) == ["item-outside-iteration"]


def test_items_must_name_a_foreach_around_the_action():
    actions = {
        "Each": loop({}),
        "After": {"type": "Compose", "inputs": ["@{items('Each')}", "@items('Each')"]},
    }
    (problem,) = problems(actions)  # the same problem twice is reported once, at the first
    assert problem == ActionProblem(
        "error",
        "item-outside-iteration",
        "After uses items('Each'), but no Foreach of that name encloses it",
        ("After", "inputs", 0),
        False,
    )


def test_text_that_only_looks_like_item_is_not_an_expression():
    actions = {
        "Note": {"type": "Compose", "inputs": "each item() is read"},
        "Quoted": {"type": "Compose", "inputs": "@concat('item()', '')"},
        "Escaped": {"type": "Compose", "inputs": "@@item()"},
        "Unparsed": {"type": "Compose", "inputs": "@item(("},
        "Noted": {"type": "Compose", "inputs": "x", "description": "@{item()}"},
        "Templated": {"type": "Compose", "inputs": "@items('TFTPL_TOKEN')"},
    }
    assert findings(actions) == []
