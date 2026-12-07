import copy
import json

import pytest

from fakes.logicapps import (
    ARM_RESOURCE,
    BARE,
    CODE_VIEW,
    ORDERED,
    REFERENCES,
    SCHEMA,
    SECURE_CODE_VIEW,
    dispatcher,
)
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.microsoft.logicapps import (
    action_findings,
    check,
    compare,
    connection_references,
    connections_of,
    deploy_order,
    expression_findings,
    parameter_status,
    parse,
    rewrite_references,
    wdl,
    with_parameter_defaults,
)


def doc(document, name=None):
    return parse(json.dumps(document), default_name=name)


def without(document, key):
    changed = copy.deepcopy(document)
    del changed["parameters"][key]
    return changed


def status_of(document, name, **options):
    return next(item for item in parameter_status(doc(document), **options) if item.name == name)


# Parameter status ------------------------------------------------------------------


def test_a_wrapper_value_satisfies_its_declaration():
    status = status_of(CODE_VIEW, "ticket_prefix")
    assert (status.satisfied, status.satisfied_by) == (True, "wrapper")


def test_connections_is_always_satisfied_since_the_deployment_tool_generates_it():
    assert status_of(CODE_VIEW, "$connections").satisfied_by == "generated"


def test_a_declaration_with_no_value_anywhere_is_unsatisfied_and_named():
    status = status_of(without(CODE_VIEW, "ticket_prefix"), "ticket_prefix")
    assert (status.satisfied, status.satisfied_by) == (False, "none")
    assert "code-view" in status.reason


def test_a_default_value_or_a_supplied_name_satisfies_it():
    defaulted = copy.deepcopy(BARE)
    defaulted["parameters"]["ticket_prefix"]["defaultValue"] = "SIR"
    assert status_of(defaulted, "ticket_prefix").satisfied_by == "default"
    assert status_of(BARE, "ticket_prefix", supplied=["ticket_prefix"]).satisfied_by == "supplied"


def test_a_wrapper_never_satisfies_a_secure_parameter():
    status = status_of(SECURE_CODE_VIEW, "api_secret")
    assert (status.secure, status.satisfied) == (True, False)
    assert "secret stays out" in status.reason


def test_a_bare_definitions_declarations_are_not_read_as_values():
    status = status_of(BARE, "ticket_prefix")
    assert not status.satisfied
    assert "bare definition" in status.reason


# The offline check -------------------------------------------------------------------


def rules(document, **options) -> list[str]:
    return [finding.rule for finding in check(doc(document), **options)]


def test_a_complete_definition_has_no_errors():
    assert rules(CODE_VIEW, connections=["servicenow", "azuresentinel"]) == []


def test_every_rule_fires_on_the_definition_that_breaks_it():
    assert rules(without(CODE_VIEW, "ticket_prefix"), connections=["x"]) == [
        "parameter-has-no-value"
    ]
    assert "supplied-parameter-not-declared" in rules(
        CODE_VIEW, supplied=["nope"], connections=["x"]
    )
    assert "connections-not-declared" in rules(ARM_RESOURCE, connections=["servicenow"])
    assert "callback-trigger-not-found" in rules(
        CODE_VIEW, connections=["x"], callback_trigger="When"
    )
    assert rules(CODE_VIEW, connections=["x"], callback_trigger="manual") == []


def test_warnings_for_what_deploys_then_surprises():
    assert rules(CODE_VIEW) == ["connections-unwired"]
    empty = {"definition": {"parameters": {}}, "parameters": {}}
    assert rules(empty) == ["no-trigger", "no-actions"]


def test_errors_come_before_warnings():
    findings = check(doc(without(CODE_VIEW, "ticket_prefix")))
    assert [finding.severity for finding in findings] == ["error", "warning"]


# The action rules, through check -----------------------------------------------------


def test_the_action_rules_run_as_part_of_the_check():
    assert rules(ORDERED) == []
    broken = copy.deepcopy(ORDERED)
    broken["definition"]["actions"]["Done"]["runAfter"] = {"Keep": ["Succeeded"]}
    found = check(doc(broken, name="router"))
    assert [(item.workflow, item.rule) for item in found] == [("router", "runafter-not-sibling")]


@pytest.mark.parametrize("shape", ["code-view", "arm", "bare"])
def test_each_action_problem_is_placed_where_it_is(shape):
    actions = copy.deepcopy(ORDERED["definition"]["actions"])
    actions["Done"]["runAfter"] = {"Keep": ["Succeeded"]}
    actions["Each"]["actions"]["Decide"]["else"]["actions"]["No"] = {
        "type": "Compose",
        "inputs": {"name": "@items('Elsewhere')"},
    }
    actions["Each"]["actions"]["Route"]["cases"]["b"]["actions"]["CaseB"] = {"type": "Until"}
    definition = {"triggers": {"manual": {"type": "Request"}}, "actions": actions}
    document = {
        "bare": definition,
        "code-view": {"definition": definition},
        "arm": {"properties": {"definition": definition}},
    }[shape]
    text = json.dumps(document, indent=2)
    lines = text.splitlines()
    found = action_findings(parse(text))
    placed = [(finding.rule, lines[finding.line - 1].strip()) for finding in found]
    assert placed == [
        ("runafter-not-sibling", '"Keep": ['),
        ("action-shape", '"CaseB": {'),
        ("item-outside-iteration", '"name": "@items(\'Elsewhere\')"'),
    ]
    assert lines[found[0].line - 1][found[0].column - 1] == '"'


# Connections ---------------------------------------------------------------------------


def test_connections_are_read_with_their_ids_and_managed_identity():
    found = {item.key: item for item in connections_of(doc(CODE_VIEW))}
    assert found["servicenow"].connection_name == "api-servicenow"
    assert found["servicenow"].connection_id.endswith("/connections/api-servicenow")
    assert found["servicenow"].managed_identity
    assert not found["azuresentinel"].managed_identity


def test_a_bare_definition_resolves_no_connections():
    assert connections_of(doc(BARE)) == []


def references_by_key(document):
    return {item.key: item for item in connection_references(doc(document))}


def test_references_are_found_in_triggers_and_nested_actions():
    found = references_by_key(REFERENCES)
    assert len(found) == 2
    assert found["azuresentinel"].used_by == ("triggers/Incident",)
    assert found["servicenow"].used_by == ("Outer/Find",)
    assert all(item.wired is True for item in found.values())


def test_a_key_the_wrapper_does_not_wire_is_flagged():
    mismatched = copy.deepcopy(REFERENCES)
    wired = mismatched["parameters"]["$connections"]["value"]
    wired["service-now"] = wired.pop("servicenow")
    assert references_by_key(mismatched)["servicenow"].wired is False


def test_a_bare_definition_leaves_wired_unknown():
    found = references_by_key(REFERENCES["definition"])
    assert found
    assert {item.wired for item in found.values()} == {None}


def test_each_key_is_counted_once_per_action():
    twice = copy.deepcopy(REFERENCES)
    find = twice["definition"]["actions"]["Outer"]["actions"]["Find"]
    find["inputs"]["path"] = "@parameters('$connections')['servicenow']['connectionId']"
    assert references_by_key(twice)["servicenow"].used_by == ("Outer/Find",)


# Deploy order -------------------------------------------------------------------------


def test_a_leaf_deploys_first_its_caller_next_and_that_callers_caller_last():
    steps = deploy_order(
        [
            doc(dispatcher("dispatcher"), "router"),
            doc(dispatcher(None), "handler"),
            doc(dispatcher("handler"), "dispatcher"),
        ]
    )
    assert [(step.workflow, step.tier, step.depends_on) for step in steps] == [
        ("handler", 0, ()),
        ("dispatcher", 1, ("handler",)),
        ("router", 2, ("dispatcher",)),
    ]


def test_a_dispatch_cycle_has_no_order():
    with pytest.raises(InputError, match="cycle"):
        deploy_order([doc(dispatcher("beta"), "alpha"), doc(dispatcher("alpha"), "beta")])


def test_merely_naming_a_sibling_is_not_dispatching_to_it():
    uri = "https://management.azure.com/providers/Microsoft.Logic/workflows/handler/runs"
    watchdog = {
        "definition": {"actions": {"Probe": {"type": "Http", "inputs": {"uri": uri}}}},
        "parameters": {},
    }
    steps = {
        step.workflow: step
        for step in deploy_order([doc(dispatcher(None), "handler"), doc(watchdog, "watchdog")])
    }
    assert (steps["watchdog"].tier, steps["watchdog"].depends_on) == (0, ())


def test_a_dispatch_inside_a_switch_case_counts():
    call = dispatcher("handler")["definition"]["actions"]["Call"]
    switcher = {
        "definition": {
            "actions": {"Route": {"type": "Switch", "cases": {"mde": {"actions": {"Call": call}}}}}
        },
        "parameters": {},
    }
    steps = {
        step.workflow: step
        for step in deploy_order([doc(switcher, "switcher"), doc(dispatcher(None), "handler")])
    }
    assert steps["switcher"].depends_on == ("handler",)


def test_workflow_ids_match_case_insensitively_and_names_must_be_unique():
    shouting = dispatcher("HANDLER")
    steps = {
        step.workflow: step
        for step in deploy_order([doc(shouting, "caller"), doc(dispatcher(None), "handler")])
    }
    assert steps["caller"].depends_on == ("handler",)
    with pytest.raises(InputError, match="both called 'same'"):
        deploy_order([doc(BARE, "same"), doc(BARE, "same")])


# Compare -----------------------------------------------------------------------------


def test_a_definition_equals_itself_across_shapes():
    assert compare(doc(CODE_VIEW), doc(CODE_VIEW)) == []
    code_view = {
        "definition": ARM_RESOURCE["properties"]["definition"],
        "parameters": ARM_RESOURCE["properties"]["parameters"],
    }
    assert compare(doc(code_view), doc(ARM_RESOURCE), parameter_values=True) == []


def test_changes_additions_and_removals_are_reported_by_json_path():
    changed = copy.deepcopy(CODE_VIEW)
    changed["definition"]["actions"]["Compose"]["inputs"] = "other"
    changed["definition"]["actions"]["New"] = {"type": "Compose"}
    del changed["definition"]["contentVersion"]
    found = {item.path: item.change for item in compare(doc(CODE_VIEW), doc(changed))}
    assert found == {
        "definition.actions.Compose.inputs": "changed",
        "definition.actions.New": "added",
        "definition.contentVersion": "missing",
    }


def test_arrays_are_compared_by_index_and_values_optionally():
    left = copy.deepcopy(CODE_VIEW)
    right = copy.deepcopy(CODE_VIEW)
    right["parameters"]["category_map"]["value"].append({"contains": "Phish", "value": "Phishing"})
    assert compare(doc(left), doc(right)) == []
    found = compare(doc(left), doc(right), parameter_values=True)
    assert [(item.path, item.change) for item in found] == [
        ("parameters.category_map.value[1]", "added")
    ]


# Lifting between estates -----------------------------------------------------------


def test_defaults_are_copied_down_from_the_wrapper():
    definition, added = with_parameter_defaults(doc(CODE_VIEW))
    assert added == 3
    assert definition["parameters"]["ticket_prefix"]["defaultValue"] == "SIR"
    assert definition["parameters"]["retry_count"]["defaultValue"] == 3
    assert definition["parameters"]["$connections"] == {"type": "Object", "defaultValue": {}}
    # The result stands alone: a bare definition with nothing unsatisfied.
    assert all(item.satisfied for item in parameter_status(doc(definition)))


def test_defaults_never_copy_a_secret_and_respect_existing_ones():
    definition, added = with_parameter_defaults(doc(SECURE_CODE_VIEW))
    assert added == 0
    assert "defaultValue" not in definition["parameters"]["api_secret"]
    present = copy.deepcopy(CODE_VIEW)
    present["definition"]["parameters"]["ticket_prefix"]["defaultValue"] = "OLD"
    kept, _ = with_parameter_defaults(doc(present))
    assert kept["parameters"]["ticket_prefix"]["defaultValue"] == "OLD"
    forced, _ = with_parameter_defaults(doc(present), force=True)
    assert forced["parameters"]["ticket_prefix"]["defaultValue"] == "SIR"


def test_a_bare_definition_has_no_values_to_copy():
    with pytest.raises(InputError, match="bare definition"):
        with_parameter_defaults(doc(BARE))


def test_references_are_rewritten_in_order_and_nothing_else_changes():
    text = '{"id": "/subscriptions/aaa/resourceGroups/rg-old/x", "keep": "rg-older"}'
    rewritten = rewrite_references(
        text, [("/subscriptions/aaa", "/subscriptions/bbb"), ("rg-old/", "rg-new/")]
    )
    assert rewritten == '{"id": "/subscriptions/bbb/resourceGroups/rg-new/x", "keep": "rg-older"}'
    with pytest.raises(InputError, match="something to find"):
        rewrite_references(text, [("", "x")])


# Against Logic Apps' own schema, corrected -----------------------------------------------

BROKEN_ACTIONS = {
    "Call": {"type": "Htpp", "inputs": {}},
    "Fetch": {"type": "Http", "inputs": {"retryPolicy": {"type": "never"}}},
}


def test_each_problem_is_placed_where_it_is_in_a_code_view_export(monkeypatch):
    document = copy.deepcopy(CODE_VIEW)
    document["definition"]["actions"] = BROKEN_ACTIONS
    text = json.dumps(document, indent=2)
    findings = [
        finding
        for finding in check(parse(text, default_name="router"), schema=wdl.schema())
        if finding.rule.startswith("schema-")
    ]
    lines = text.splitlines()
    placed = [(finding.rule, lines[finding.line - 1].strip()) for finding in findings]
    assert placed == [
        ("schema-one-of", '"type": "Htpp",'),
        ("schema-enum", '"type": "never"'),
        ("schema-required", '"inputs": {'),  # an HTTP call's method
        ("schema-required", '"inputs": {'),  # and its uri
    ]
    assert findings[0].message.startswith("actions.Call.type: Htpp is not one of")
    assert all(finding.workflow == "router" and finding.column for finding in findings)


@pytest.mark.parametrize("shape", ["bare", "arm"])
def test_each_shape_places_its_problems(monkeypatch, shape):
    if shape == "bare":
        document = copy.deepcopy(BARE)
        definition = document
    else:
        document = copy.deepcopy(ARM_RESOURCE)
        definition = document["properties"]["definition"]
    definition["contentVersion"] = "1.0.0.0"
    definition["actions"] = BROKEN_ACTIONS
    text = json.dumps(document, indent=1)
    findings = check(parse(text), schema=wdl.schema())
    lines = text.splitlines()
    schema_lines = [lines[f.line - 1].strip() for f in findings if f.rule.startswith("schema-")]
    assert schema_lines == ['"type": "Htpp",', '"type": "never"', '"inputs": {', '"inputs": {']


def test_a_value_a_template_has_yet_to_fill_in_is_passed_over(monkeypatch):
    text = (
        f'{{"$schema": "{SCHEMA}", "contentVersion": "1.0.0.0", '
        '"actions": {"Fetch": {"type": "Http", '
        '"inputs": {"method": "GET", "uri": "${uri}", "retryPolicy": {"type": "${retry_type}"}}}, '
        '"${name}": {"type": "Htpp"}, "Other": {"type": "Htpp"}}}'
    )
    findings = check(parse(text), schema=wdl.schema())
    schema_findings = [f for f in findings if f.rule.startswith("schema-")]
    assert [(f.message[:17], f.line, f.column) for f in schema_findings] == [
        ("actions.Other.typ", 1, text.index("Htpp", text.index("Other")))
    ]


def test_a_token_across_lines_in_text_leaves_problems_unplaced(monkeypatch):
    text = '{"actions": {"Call": {"type": "Htpp", "inputs": "${join(",\n", x)}"}}}'
    findings = [f for f in check(parse(text), schema=wdl.schema()) if f.rule[:7] == "schema-"]
    assert "schema-one-of" in [f.rule for f in findings]
    assert {(f.line, f.column) for f in findings} == {(None, None)}


def test_without_a_schema_nothing_is_placed():
    findings = check(doc(BARE))
    assert findings
    assert all(finding.line is None and finding.column is None for finding in findings)


# Expressions -------------------------------------------------------------------------------

EXPRESSIONS = {
    "Note": {
        "type": "Compose",
        "inputs": "@concat('a', )",
        "description": "@notes are not read(",
        "metadata": {"x": "@nor is this("},
    },
    "Loop": {
        "type": "Foreach",
        "foreach": "@body('Read')",
        "actions": {"Inner": {"type": "Compose", "inputs": "@concatt('a')"}},
    },
    "When": {
        "type": "If",
        "expression": {"and": [{"equals": ["@x(", 1]}]},
        "actions": {},
        "else": {"actions": {"No": {"type": "Compose", "inputs": "Hi @{frobnicate()}"}}},
    },
    "Pick": {
        "type": "Switch",
        "expression": "@first(1)",
        "cases": {"A": {"case": "a", "actions": {"In": {"type": "Compose", "inputs": ["@x("]}}}},
        "default": {"actions": {"D": {"type": "Compose", "inputs": "@decodeBase64('a')"}}},
    },
}


def _expression_rows(text, **found):
    lines = text.splitlines()
    return [
        (finding.rule, finding.message.split(":")[0], lines[finding.line - 1].strip()[:12])
        for finding in check(parse(text, default_name="router"), **found)
        if finding.rule.startswith("expression-")
    ]


def test_each_expression_azure_would_refuse_is_placed_where_it_is():
    document = copy.deepcopy(CODE_VIEW)
    definition = document["definition"]
    definition["triggers"]["Poll"] = {"type": "Http", "inputs": {"uri": "@{parameters('u'}"}}
    definition["actions"] = EXPRESSIONS
    definition["outputs"] = {"result": {"type": "String", "value": "@sbustring('a', 1)"}}
    assert _expression_rows(json.dumps(document, indent=2)) == [
        ("expression-syntax", "triggers.Poll.inputs.uri", '"uri": "@{pa'),
        ("expression-syntax", "actions.Note.inputs", '"inputs": "@'),
        ("expression-unknown-function", "actions.Loop.actions.Inner.inputs", '"inputs": "@'),
        ("expression-syntax", "actions.When.expression.and[0].equals[0]", '"@x(",'),
        ("expression-unknown-function", "actions.When.else.actions.No.inputs", '"inputs": "H'),
        ("expression-syntax", "actions.Pick.cases.A.actions.In.inputs[0]", '"@x("'),
        ("expression-unknown-function", "outputs.result.value", '"value": "@s'),
        ("expression-deprecated", "actions.Pick.default.actions.D.inputs", '"inputs": "@'),
    ]


def test_an_arm_export_s_expressions_are_placed_too():
    document = copy.deepcopy(ARM_RESOURCE)
    document["properties"]["definition"]["actions"] = {"Call": {"type": "Compose", "inputs": "@a("}}
    rows = _expression_rows(json.dumps(document, indent=1))
    assert rows == [("expression-syntax", "actions.Call.inputs", '"inputs": "@')]


def test_a_template_s_tokens_are_taken_as_values():
    text = (
        '{"actions": {"Call": {"type": "Compose", "inputs": "@equals(${count}, 1)"}, '
        '"Join": {"type": "Compose", "inputs": "@{concat(${a} ${b})}"}, '
        '"${name}": {"type": "Compose", "inputs": "@concatt(1)"}}}'
    )
    findings = [f for f in check(parse(text)) if f.rule.startswith("expression-")]
    assert [(f.rule, f.message[:9], f.line) for f in findings] == [
        ("expression-unknown-function", "actions.T", None)  # under a token: unplaced
    ]


def test_a_definition_with_no_expression_problems_has_no_expression_findings():
    assert expression_findings(doc(CODE_VIEW)) == []


def test_steps_and_branches_of_the_wrong_shape_are_passed_over():
    text = json.dumps(
        {"actions": {"Odd": 1, "When": {"type": "If", "else": 5, "actions": {"A": "@x("}}}}
    )
    assert [f for f in check(parse(text)) if f.rule.startswith("expression-")] == []
